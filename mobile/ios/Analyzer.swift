import SwiftUI
import Foundation

struct Snapshot: Decodable {
    let counts: [String:Int]
    let overdue: Int
    let pending: Int
}

final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

@main struct Analyzer: App {
    var body: some Scene { WindowGroup { Dashboard() } }
}

struct Dashboard: View {
    @Environment(\.scenePhase) var phase
    @State private var host = ""
    @State private var key = ""
    @State private var message = ""
    @State private var generation = 0

    var body: some View {
        NavigationStack {
            Form {
                Section("Team overview") {
                    Text("Verify the HTTPS address with your administrator before entering a viewer key.")
                    TextField("https://console.example", text: $host)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    SecureField("Viewer key", text: $key)
                    Button("Check status") {
                        let secret = key
                        key = ""
                        generation += 1
                        let ticket = generation
                        let origin = host
                        message = "Checking…"
                        Task { await fetch(origin, secret, ticket) }
                    }.disabled(key.isEmpty || host.isEmpty)
                }
                if !message.isEmpty { Text(message).privacySensitive() }
                Button("Clear session") { clear() }
            }.navigationTitle("Web Log Analyzer")
        }.onChange(of: phase) { if phase != .active { clear() } }
    }

    func clear() { generation += 1; key = ""; message = "" }

    @MainActor func fetch(_ origin: String, _ secret: String, _ ticket: Int) async {
        guard ticket == generation else { return }
        guard origin.range(of: #"^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$"#,options:.regularExpression) != nil,
              let base = URL(string: origin) else {
            message = "Enter an HTTPS origin."
            return
        }
        var request = URLRequest(url: base.appendingPathComponent("summary"),timeoutInterval:10)
        request.setValue("Bearer "+secret,forHTTPHeaderField:"Authorization")
        let session = URLSession(configuration:.ephemeral,delegate:NoRedirect(),delegateQueue:nil)
        defer { session.invalidateAndCancel() }
        do {
            let (bytes,response) = try await session.bytes(for:request)
            guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
            var data = Data()
            for try await byte in bytes {
                guard data.count < 1048576 else { throw URLError(.dataLengthExceedsMaximum) }
                data.append(byte)
            }
            let item = try JSONDecoder().decode(Snapshot.self,from:data)
            if ticket == generation {
                let count = item.counts["Open"] ?? 0
                message = "\(origin)\nOpen incidents   \(count)\nOverdue   \(item.overdue)\nEvents waiting   \(item.pending)"
            }
        } catch {
            if ticket == generation { message = "Check the server, certificate and key." }
        }
    }
}
