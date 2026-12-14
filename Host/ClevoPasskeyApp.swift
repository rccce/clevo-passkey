import Foundation
import SwiftUI

@main
struct ClevoPasskeyApp: App {
    var body: some Scene {
        WindowGroup("Clevo Passkey Lab") {
            VStack(alignment: .leading, spacing: 12) {
                Label("Clevo Passkey Lab", systemImage: "key.horizontal")
                    .font(.title2)
                Text("Intel build scaffold")
                    .font(.headline)
                Text("This build tests app and extension packaging only. " +
                     "It never registers a passkey, signs a browser challenge, " +
                     "or changes macOS authentication.")
                    .fixedSize(horizontal: false, vertical: true)
                Text("Provider embedded: " + (providerEmbedded ? "yes" : "no"))
                    .monospaced()
            }
            .padding(24)
            .frame(width: 460)
        }
        .windowResizability(.contentSize)
    }

    private var providerEmbedded: Bool {
        guard let plugIns = Bundle.main.builtInPlugInsURL else { return false }
        return FileManager.default.fileExists(atPath:
            plugIns.appendingPathComponent("ClevoProvider.appex").path
        )
    }
}
