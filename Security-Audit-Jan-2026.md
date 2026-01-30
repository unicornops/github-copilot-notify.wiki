Welcome to the github-copilot-notify wiki!
# Security Audit Report: GitHub Copilot Usage Notifier

**Audit Date:** 2026-01-29
**Auditor:** Claude (Opus 4.5)
**Application Version:** 1.0.0

## Executive Summary

This macOS menu bar application displays GitHub Copilot premium request usage. The app uses WebKit-based authentication to obtain GitHub session cookies and makes API calls to an internal GitHub endpoint. Overall, the authentication architecture is sound, but several security improvements are needed, particularly around sandboxing and credential storage.

---

## Critical Issues

### 1. App Sandbox Disabled

**File:** `GithubCopilotNotify/GithubCopilotNotify.entitlements:4-5`

**Current State:**

```xml
<key>com.apple.security.app-sandbox</key>
<false/>
```

**Risk:** Without sandboxing, the app has unrestricted filesystem, network, and inter-process communication access. If compromised, an attacker could access any user data.

**Recommendation:** Enable App Sandbox with minimal required entitlements:

```xml
<key>com.apple.security.app-sandbox</key>
<true/>
<key>com.apple.security.network.client</key>
<true/>
```

---

### 2. Session Cookies Stored in Shared HTTPCookieStorage

**File:** `GithubCopilotNotify/GitHubWebAuthClient.swift:112-118`

**Current State:**

```swift
let cookieStorage = HTTPCookieStorage.shared
for cookie in cookies where cookie.domain.contains("github.com") {
    cookieStorage.setCookie(cookie)
}
```

**Risk:** `HTTPCookieStorage.shared` is accessible to other processes when sandboxing is disabled. The `user_session` cookie provides full GitHub account access.

**Recommendation:** Store sensitive cookies in the macOS Keychain instead:

```swift
import Security

func saveCookieToKeychain(cookie: HTTPCookie) throws {
    let cookieData = try NSKeyedArchiver.archivedData(
        withRootObject: cookie.properties ?? [:],
        requiringSecureCoding: true
    )
    
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "ie.unicornops.GithubCopilotNotify",
        kSecAttrAccount as String: cookie.name,
        kSecValueData as String: cookieData,
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    ]
    
    SecItemDelete(query as CFDictionary)
    SecItemAdd(query as CFDictionary, nil)
}
```

---

## High Priority Issues

### 3. No URL Validation in WebView Navigation

**File:** `GithubCopilotNotify/GitHubWebAuthClient.swift:64-72`

**Current State:**

```swift
func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
    guard let url = webView.url?.absoluteString else { return }
    
    if url.hasPrefix("https://github.com/") && !url.contains("/login") && !url.contains("/sessions") {
        extractCookies()
    }
}
```

**Risk:** Using `hasPrefix` and `contains` for URL validation is fragile. A malicious redirect could potentially trigger cookie extraction on an unintended domain (e.g., `https://github.com.attacker.com/`).

**Recommendation:** Use proper URL parsing with host validation:

```swift
func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
    guard let url = webView.url,
          let host = url.host,
          (host == "github.com" || host.hasSuffix(".github.com")),
          url.scheme == "https" else { return }
    
    let path = url.path
    if !path.hasPrefix("/login") && !path.hasPrefix("/sessions") {
        extractCookies()
    }
}
```

---

### 4. No Navigation Policy Delegate to Prevent Malicious Redirects

**File:** `GithubCopilotNotify/GitHubWebAuthClient.swift`

**Current State:** Only `didFinish` navigation delegate is implemented.

**Risk:** The WebView could be redirected to a malicious site that attempts phishing or cookie theft.

**Recommendation:** Implement `decidePolicyFor` to restrict navigation to GitHub domains only:

```swift
func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction, 
             decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
    guard let url = navigationAction.request.url,
          let host = url.host else {
        decisionHandler(.cancel)
        return
    }
    
    let allowedHosts = ["github.com", "github.githubassets.com", "avatars.githubusercontent.com"]
    let isAllowed = allowedHosts.contains(host) || host.hasSuffix(".github.com")
    
    decisionHandler(isAllowed ? .allow : .cancel)
}
```

---

### 5. Sensitive Data Logged to Console

**Files:** Multiple files contain debug logging

**Examples:**

- `GitHubWebAuthClient.swift:68`: `print("Navigated to: \(url)")`
- `GitHubWebAuthClient.swift:95`: `print("Found cookie: \(cookie.name)")`
- `CopilotSessionAPI.swift:73`: Logs cookie count
- `CopilotSessionAPI.swift:108-109`: Logs usage data

**Risk:** Console logs persist in system logs and can be accessed by other applications or during forensic analysis.

**Recommendation:**

1. Remove all `print()` statements in release builds using a logging wrapper:

```swift
import os.log

private let logger = Logger(subsystem: "ie.unicornops.GithubCopilotNotify", category: "auth")

#if DEBUG
logger.debug("Navigation to: \(url, privacy: .private)")
#endif
```

2. Never log cookie values, even partially:

```swift
// BAD: print("Found cookie: \(cookie.name)")
// GOOD: logger.debug("Found \(cookies.count) cookies")
```

---

### 6. Legacy OAuth Code Contains Security Weaknesses

**Files:** `CopilotAPI.swift`, `GitHubOAuthClient.swift`

**Issues Found:**

- `CopilotAPI.swift:81-83`: OAuth token used in Authorization header but never stored securely
- `GitHubOAuthClient.swift:239-241`: Device code copied to system clipboard (accessible to other apps)
- No token refresh or expiration handling

**Recommendation:** Delete these legacy files entirely since they are not used:

```bash
rm GithubCopilotNotify/CopilotAPI.swift
rm GithubCopilotNotify/GitHubOAuthClient.swift
```

Update Xcode project to remove file references.

---

## Medium Priority Issues

### 7. No Certificate Pinning

**File:** `GithubCopilotNotify/CopilotSessionAPI.swift:127`

**Current State:** Uses default `URLSession.shared` which trusts all system CA certificates.

**Risk:** Vulnerable to MITM attacks if a rogue CA is installed on the system.

**Recommendation:** Implement certificate pinning for github.com:

```swift
class PinnedSessionDelegate: NSObject, URLSessionDelegate {
    private let pinnedCertificates: [SecCertificate]
    
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust,
              challenge.protectionSpace.host == "github.com" else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        
        // Validate against pinned certificates
        // Implementation depends on pinning strategy (certificate vs public key)
    }
}
```

---

### 8. Timer Continues Running When App Not Needed

**File:** `GithubCopilotNotify/AppDelegate.swift:45-50`

**Current State:**

```swift
updateTimer = Timer.scheduledTimer(withTimeInterval: updateInterval, repeats: true) { ... }
```

**Risk:** Unnecessary network requests and battery drain. Timer continues even when user is signed out.

**Recommendation:** Only run timer when authenticated:

```swift
private func startUpdating() {
    stopUpdating()  // Clear any existing timer
    
    guard sessionAPIClient.hasCookies() else { return }
    
    Task { await updateUsage() }
    
    updateTimer = Timer.scheduledTimer(withTimeInterval: updateInterval, repeats: true) { [weak self] _ in
        Task { await self?.updateUsage() }
    }
}

private func stopUpdating() {
    updateTimer?.invalidate()
    updateTimer = nil
}
```

---

### 9. No Hardened Runtime Enabled

**File:** `GithubCopilotNotify.xcodeproj/project.pbxproj`

**Risk:** Without Hardened Runtime, the app is more susceptible to code injection and memory exploitation.

**Recommendation:** Enable Hardened Runtime in Xcode:

1. Select target -> Signing & Capabilities
2. Click "+ Capability"
3. Add "Hardened Runtime"
4. Add to entitlements if needed for WebKit:

```xml
<key>com.apple.security.cs.disable-library-validation</key>
<false/>
```

---

### 10. Missing Network Security Configuration

**File:** `GithubCopilotNotify/Info.plist`

**Current State:** No App Transport Security exceptions defined.

**Risk:** Default ATS is good, but explicit configuration documents security intent.

**Recommendation:** Add explicit ATS configuration to Info.plist:

```xml
<key>NSAppTransportSecurity</key>
<dict>
    <key>NSAllowsArbitraryLoads</key>
    <false/>
</dict>
```

---

## Low Priority Issues

### 11. WebView Frame Size Hardcoded

**File:** `GithubCopilotNotify/GitHubWebAuthClient.swift:41,47`

**Current State:** Fixed 800x600 window size.

**Risk:** Minor - accessibility issue rather than security, but small windows could hide security indicators in the GitHub login UI.

**Recommendation:** Use a larger default size and allow resizing:

```swift
let window = NSWindow(
    contentRect: NSRect(x: 0, y: 0, width: 1024, height: 768),
    styleMask: [.titled, .closable, .resizable, .miniaturizable],
    ...
)
window.minSize = NSSize(width: 800, height: 600)
```

---

### 12. No User Agent Customization

**File:** `GithubCopilotNotify/GitHubWebAuthClient.swift`

**Current State:** WebView uses default Safari user agent.

**Risk:** GitHub may not properly identify the app for security monitoring/logging.

**Recommendation:** Set custom application identifier in user agent:

```swift
webView.customUserAgent = "GithubCopilotNotify/1.0 (macOS; WebKit)"
```

---

### 13. Async/Await Error Handling Could Mask Issues

**File:** `GithubCopilotNotify/AppDelegate.swift:54-68`

**Current State:**

```swift
} catch {
    updateStatusBar(text: "Error")
    print("Failed to fetch usage: \(error)")
}
```

**Risk:** Generic error handling may hide authentication failures or security issues.

**Recommendation:** Implement specific error handling:

```swift
} catch let error as URLError {
    switch error.code {
    case .userAuthenticationRequired:
        updateStatusBar(text: "Session Expired")
        stopUpdating()
    case .notConnectedToInternet, .networkConnectionLost:
        updateStatusBar(text: "Offline")
    case .timedOut:
        updateStatusBar(text: "Timeout")
    default:
        updateStatusBar(text: "Error")
    }
    #if DEBUG
    print("API error: \(error)")
    #endif
}
```

---

### 14. Missing Privacy Manifest

**File:** Not present

**Risk:** App Store may require privacy manifest for apps that access user data.

**Recommendation:** Add `PrivacyInfo.xcprivacy` file:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>NSPrivacyAccessedAPITypes</key>
    <array/>
    <key>NSPrivacyCollectedDataTypes</key>
    <array/>
    <key>NSPrivacyTrackingDomains</key>
    <array/>
    <key>NSPrivacyTracking</key>
    <false/>
</dict>
</plist>
```

---

## Summary of Recommendations

| Priority | Issue | Action |
|----------|-------|--------|
| Critical | App Sandbox disabled | Enable sandbox in entitlements |
| Critical | Cookies in shared storage | Migrate to Keychain storage |
| High | Weak URL validation | Use proper URL parsing with host check |
| High | No navigation policy | Implement `decidePolicyFor` delegate |
| High | Debug logging | Remove/conditionalize print statements |
| High | Legacy OAuth code | Delete unused CopilotAPI.swift and GitHubOAuthClient.swift |
| Medium | No certificate pinning | Implement pinning for github.com |
| Medium | Timer always runs | Stop timer when signed out |
| Medium | No Hardened Runtime | Enable in Xcode project |
| Medium | Missing ATS config | Add explicit NSAppTransportSecurity |
| Low | Fixed window size | Use larger resizable window |
| Low | Default user agent | Set custom user agent |
| Low | Generic error handling | Add specific error cases |
| Low | No privacy manifest | Add PrivacyInfo.xcprivacy |

---

## Implementation Notes

When implementing these recommendations:

1. **Start with Critical issues** - Sandbox and Keychain migration should be done together
2. **Test thoroughly** - Enabling sandbox may break functionality that relies on unrestricted access
3. **High priority items** can be implemented incrementally
4. **Medium/Low items** are improvements that enhance security posture but are not urgent

## Files to Modify

- `GithubCopilotNotify/GithubCopilotNotify.entitlements` - Enable sandbox
- `GithubCopilotNotify/GitHubWebAuthClient.swift` - URL validation, navigation policy, Keychain storage
- `GithubCopilotNotify/CopilotSessionAPI.swift` - Keychain integration, certificate pinning, logging
- `GithubCopilotNotify/AppDelegate.swift` - Timer management, error handling
- `GithubCopilotNotify/Info.plist` - ATS configuration
- `GithubCopilotNotify.xcodeproj/project.pbxproj` - Hardened Runtime, remove legacy files

## Files to Delete

- `GithubCopilotNotify/CopilotAPI.swift` - Legacy, unused
- `GithubCopilotNotify/GitHubOAuthClient.swift` - Legacy, unused

## Files to Create

- `GithubCopilotNotify/PrivacyInfo.xcprivacy` - Privacy manifest
