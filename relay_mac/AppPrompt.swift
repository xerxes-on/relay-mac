import AppKit
import ApplicationServices
import Security

struct Target: Codable, Equatable {
    let pid: pid_t
    let window: String
    let field: String
    let position: [Double]
}

struct Fill: Decodable {
    let target: Target
    let password: String
}

func attribute(_ element: AXUIElement, _ name: String) -> CFTypeRef? {
    var result: CFTypeRef?
    guard AXUIElementCopyAttributeValue(element, name as CFString, &result) == .success else {
        return nil
    }
    return result
}

func element(_ parent: AXUIElement, _ name: String) -> AXUIElement? {
    guard let value = attribute(parent, name), CFGetTypeID(value) == AXUIElementGetTypeID() else {
        return nil
    }
    return (value as! AXUIElement)
}

func signedAs(_ pid: pid_t, _ expected: String) -> Bool {
    var code: SecCode?
    var requirement: SecRequirement?
    let attributes = [kSecGuestAttributePid as String: NSNumber(value: pid)] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess,
          SecRequirementCreateWithString(expected as CFString, [], &requirement) == errSecSuccess,
          let code, let requirement
    else { return false }
    return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
}

func locate(bundle: String, requirement: String) -> (Target, AXUIElement)? {
    guard AXIsProcessTrusted(),
          let application = NSWorkspace.shared.frontmostApplication,
          application.bundleIdentifier == bundle,
          signedAs(application.processIdentifier, requirement)
    else { return nil }
    let pid = application.processIdentifier
    let app = AXUIElementCreateApplication(pid)
    guard let window = element(app, kAXFocusedWindowAttribute),
          let field = element(app, kAXFocusedUIElementAttribute),
          let owningWindow = element(field, kAXWindowAttribute),
          CFEqual(owningWindow, window),
          attribute(field, kAXSubroleAttribute) as? String == kAXSecureTextFieldSubrole,
          let value = attribute(field, kAXPositionAttribute),
          CFGetTypeID(value) == AXValueGetTypeID()
    else { return nil }
    var fieldPID: pid_t = 0
    var position = CGPoint.zero
    var settable = DarwinBoolean(false)
    guard AXUIElementGetPid(field, &fieldPID) == .success, fieldPID == pid,
          AXValueGetValue(value as! AXValue, .cgPoint, &position),
          AXUIElementIsAttributeSettable(field, kAXValueAttribute as CFString, &settable) == .success,
          settable.boolValue
    else { return nil }
    let target = Target(
        pid: pid,
        window: attribute(window, kAXTitleAttribute) as? String ?? "",
        field: attribute(field, kAXIdentifierAttribute) as? String ?? "",
        position: [position.x, position.y]
    )
    return (target, field)
}

let args = CommandLine.arguments
if args.count == 2, ["check-access", "request-access"].contains(args[1]) {
    let trusted: Bool
    if args[1] == "request-access" {
        let prompt = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true]
        trusted = AXIsProcessTrustedWithOptions(prompt as CFDictionary)
    } else {
        trusted = AXIsProcessTrusted()
    }
    print(trusted ? "Accessibility is granted." : "Accessibility is not granted to this launch context.")
    exit(trusted ? 0 : 2)
}
guard args.count == 4 else { exit(1) }
let action = args[1]

do {
    if action == "inspect" {
        guard let (target, _) = locate(bundle: args[2], requirement: args[3]) else { exit(2) }
        FileHandle.standardOutput.write(try JSONEncoder().encode(target))
    } else if action == "fill" {
        let input = FileHandle.standardInput.readDataToEndOfFile()
        let fill = try JSONDecoder().decode(Fill.self, from: input)
        guard let (target, field) = locate(bundle: args[2], requirement: args[3]),
              target == fill.target,
              !fill.password.isEmpty
        else { exit(2) }
        guard AXUIElementSetAttributeValue(field, kAXValueAttribute as CFString, fill.password as CFString) == .success
        else { exit(3) }
    } else {
        exit(1)
    }
} catch {
    exit(2)
}
