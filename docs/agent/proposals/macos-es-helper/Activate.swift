// NOT BUILT HERE. UNTESTED. REFERENCE ONLY.
//
// Main of SecurityIQ.app: submits the activation (or, with --deactivate, the
// deactivation) request for the ES helper system extension and exits with
// 0 on success. The installer's postinstall runs it once:
//   /Applications/SecurityIQ.app/Contents/MacOS/SecurityIQ --activate
// With the MDM system-extension policy in place no user approval is needed.
// The app has no UI and no other function. It exists because macOS loads a
// system extension only from an app in /Applications, from
// Contents/Library/SystemExtensions/. The Go agent stays where it is today,
// a launchd daemon at /Library/SecurityIQ/bin/securityiq-agent (design doc,
// section 10).

import Foundation
import SystemExtensions

let helperID = "com.securityiq.agent.es"

final class Delegate: NSObject, OSSystemExtensionRequestDelegate {
    func request(_ r: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        return .replace // upgrades replace the running helper
    }
    func requestNeedsUserApproval(_ r: OSSystemExtensionRequest) {
        FileHandle.standardError.write("needs user approval: push the system extension policy profile\n".data(using: .utf8)!)
    }
    func request(_ r: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        print(result == .completed ? "completed" : "will complete after reboot")
        exit(0)
    }
    func request(_ r: OSSystemExtensionRequest, didFailWithError error: Error) {
        FileHandle.standardError.write("failed: \(error)\n".data(using: .utf8)!)
        exit(1)
    }
}

let delegate = Delegate()
let deactivate = CommandLine.arguments.contains("--deactivate")
let req = deactivate
    ? OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: helperID, queue: .main)
    : OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: helperID, queue: .main)
req.delegate = delegate
OSSystemExtensionManager.shared.submitRequest(req)
dispatchMain()
