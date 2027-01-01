package org.erwinkok.libp2p.security.noise

import com.southernstorm.noise.protocol.HandshakeState
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.close
import io.ktor.utils.io.jvm.javaio.toByteReadChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readFully
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.erwinkok.libp2p.core.host.LocalIdentity
import org.erwinkok.libp2p.core.host.PeerId
import org.erwinkok.libp2p.core.network.Connection
import org.erwinkok.libp2p.crypto.secp256k1.Secp256k1
import org.erwinkok.result.getOrThrow

// Each process runs one handshake. Keep the final hash from split as a separate check.
internal object Transcript {
    lateinit var hash: ByteArray
    val hashes = mutableListOf<String>()

    // HandshakeState.getHandshakeHash() is restricted to completed handshakes.
    // Read the underlying SymmetricState getter directly for the running hash.
    fun record(state: HandshakeState) {
        val field = HandshakeState::class.java.getDeclaredField("symmetric")
        field.isAccessible = true
        val symmetric = field.get(state)
        val getter = symmetric.javaClass.getDeclaredMethod("getHandshakeHash")
        getter.isAccessible = true
        val bytes = getter.invoke(symmetric) as ByteArray
        hashes.add(bytes.toHexString())
    }
}

private class Pipes : Connection {
    override val jobContext = Job()
    override val input = System.`in`.toByteReadChannel()
    override val output = ByteChannel()

    suspend fun drain() {
        val bytes = ByteArray(8192)
        while (true) {
            val size = output.readAvailable(bytes)
            if (size < 0) break
            System.out.write(bytes, 0, size)
            System.out.flush()
        }
    }

    override fun close() {
        input.cancel()
        output.close()
        jobContext.complete()
    }
}

private suspend fun Connection.send(bytes: ByteArray) {
    output.writeFully(bytes)
    output.flush()
}

fun main(args: Array<String>) = runBlocking {
    val control = args.size == 3 && args[2] == "--control" && args[0] == "initiator"
    val custom = args.size >= 4 && args[2] == "--transport"
    require(args.size == 2 || control || custom)
    val sizes = args.drop(3).map { arg ->
        require(arg.all { it in '0'..'9' })
        arg.toInt().also { require(it in 1..131039) }
    }
    val expected = PeerId.fromString(args[1]).getOrThrow()
    val key = ByteArray(32).apply { this[31] = if (control) 1 else 2 }
    val identity = LocalIdentity.fromPrivateKey(Secp256k1.unmarshalPrivateKey(key).getOrThrow()).getOrThrow()
    val transport = NoiseTransport(this, identity)
    val pipes = Pipes()
    val outgoing = launch { pipes.drain() }
    try {
        val secure = when (args[0]) {
            "initiator" -> transport.secureOutbound(pipes, expected)
            "responder" -> transport.secureInbound(pipes, expected)
            else -> error("expected initiator or responder")
        }.getOrThrow()

        val local = secure.localIdentity.peerId
        val remote = secure.remoteIdentity.peerId
        check(remote == expected)
        val messages = if (custom) {
            sizes.asSequence().map { n -> ByteArray(n) { ((it + n) % 251).toByte() } }
        } else {
            sequenceOf("ethlib".toByteArray(), ByteArray(256) { it.toByte() }, "noise-xx".repeat(512).toByteArray())
        }
        for (want in messages) {
            if (control) secure.send(want)
            val got = ByteArray(want.size)
            secure.input.readFully(got)
            check(got.contentEquals(want)) { "plaintext differs for ${want.size} bytes" }
            if (!control) secure.send(got)
        }
        secure.output.flushAndClose()
        outgoing.join()
        val hash = Transcript.hash.toHexString()
        val hashes = Transcript.hashes.joinToString(",") { "\"$it\"" }
        System.err.println("""{"local_peer":"$local","remote_peer":"$remote","handshake_hash":"$hash","handshake_hashes":[$hashes]}""")
    } finally {
        pipes.close()
        coroutineContext.cancelChildren()
    }
}
