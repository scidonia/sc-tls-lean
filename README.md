# sc-tls

A Lean 4 package that owns one OpenSSL session bridge and a runtime-free TLS session, so that any
Lean runtime — plain blocking `IO`, a single-threaded carrier, or a thread-pool executor — can drive
a verified TLS stream over a socket it already owns. A session performs no I/O: the caller supplies
ciphertext to it and takes ciphertext out, and the socket stays with the caller. Verification is not
optional; a session either completes with a verified peer or fails with the check that refused it.
Non-goals: **no socket**, **no runtime**, and **no pump**. The library never opens, reads, or writes
a socket, imports no concurrency runtime, and contains no loop that pumps a session; each runtime's
pump belongs to that runtime.
