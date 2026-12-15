package bwrp.bridge

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.time.Instant

/**
 * ~/.bwrp/bridge.json tells the MCP server where the bridge listens and which token to send.
 * Written atomically with mode 0600 inside a 0700 directory.
 */
class BridgeFile(private val dir: Path = Path.of(System.getProperty("user.home"), ".bwrp")) {
    val path: Path get() = dir.resolve("bridge.json")

    fun write(url: String, token: String, instanceId: String, burpVersion: String) {
        if (!Files.isDirectory(dir)) {
            Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        }
        val json = Json.obj {
            field("url", url)
            field("token", token)
            field("instance_id", instanceId)
            field("burp_version", burpVersion)
            field("pid", ProcessHandle.current().pid())
            field("started", Instant.now().toString())
        }
        val tmp = Files.createTempFile(dir, "bridge", ".tmp", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        Files.writeString(tmp, json + "\n")
        Files.move(tmp, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    }

    /** Removes the file only if it still belongs to this instance (another Burp may have replaced it). */
    fun remove(instanceId: String) {
        runCatching {
            if (Files.exists(path) && Files.readString(path).contains("\"instance_id\":\"$instanceId\"")) Files.delete(path)
        }
    }
}
