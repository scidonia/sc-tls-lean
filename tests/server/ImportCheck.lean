import Tls.Handshake

/-!
The server import-boundary check: this module imports only `Tls.Handshake` and names its public
types and session operations, so it compiles without importing `Tls.Server` or the root `Tls` module.
It is built on demand outside the `Tls` library target.
-/

example : Tls.Handshake.Phase := .plaintext
example : Tls.Handshake.Role := .server
example : Tls.Handshake.Direction := .clientToServer
example : Tls.Handshake.CipherSuite := .aes128GcmSha256
example : Tls.Handshake.Error := .keyUpdate

#check Tls.Handshake.Config
#check Tls.Handshake.Secret
#check Tls.Handshake.Complete
#check Tls.Handshake.Event
#check Tls.Handshake.Error.alert?
#check Tls.Handshake.Session
#check Tls.Handshake.new
#check Tls.Handshake.feed
#check Tls.Handshake.drive
#check Tls.Handshake.drain
#check Tls.Handshake.abort
#check Tls.Handshake.free
