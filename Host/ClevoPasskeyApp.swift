import Foundation
import SwiftUI

@main
struct ClevoPasskeyApp: App {
    var body: some Scene {
        WindowGroup("Clevo Passkey Lab") {
            VStack(alignment: .leading, spacing: 12) {
                Label("Clevo Passkey Lab", systemImage: "key.horizontal")
                    .font(.title2)
                Text("Experimental localhost provider")
                    .font(.headline)
                Text("Use only with a disposable localhost test and the Clevo terminal helper. " +
                     "This is not a system login provider or a USB security key.")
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
