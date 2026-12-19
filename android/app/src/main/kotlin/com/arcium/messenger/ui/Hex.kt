package com.arcium.messenger.ui

/** Contacts travel between screens as the hex of their X25519 identity key. */
fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0) { "odd-length hex" }
    return ByteArray(length / 2) { i -> substring(2 * i, 2 * i + 2).toInt(16).toByte() }
}

/**
 * The contact key a chat route names: exactly 64 hex digits (32 bytes), or
 * null for anything else (missing, empty, another length, a sign or any
 * other character). Routes are made by this app's own screens, and
 * `MainActivity` drops the navigation fields another app could put on its
 * launch (tracker R-57); this check is the second line: should a wrong value
 * reach a route all the same, it must not end the process.
 */
fun peerKeyOrNull(hex: String?): ByteArray? {
    if (hex == null || hex.length != 64) return null
    if (!hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
    return hex.hexToBytes()
}
