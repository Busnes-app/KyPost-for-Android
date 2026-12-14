package org.kysecurity.mail.hosted

import javax.crypto.AEADBadTagException
import javax.crypto.KeyGenerator
import kotlin.test.*
import org.junit.Test

class MailVaultTest {
    @Test fun wrappingGeneratesFreshIvsAndOpeningRequiresTheOriginalBinding() {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val secret = ByteArray(32) { it.toByte() }
        val binding = mailKeyBinding("subscriber", "device", "scope")
        val seen = mutableSetOf<List<Byte>>()
        repeat(3) {
            val wrap = newMailWrapCipher(key)
            wrap.updateAAD(binding)
            val sealed = wrap.doFinal(secret)
            assertEquals(12, wrap.iv.size)
            assertTrue(seen.add(wrap.iv.toList()))
            val open = newMailOpenCipher(key, wrap.iv)
            open.updateAAD(binding)
            assertContentEquals(secret, open.doFinal(sealed))
            assertFailsWith<AEADBadTagException> {
                val other = newMailOpenCipher(key, wrap.iv)
                other.updateAAD(mailKeyBinding("subscriber", "other", "scope"))
                other.doFinal(sealed)
            }
            assertFailsWith<IllegalArgumentException> { newMailOpenCipher(key, wrap.iv.drop(1).toByteArray()) }
        }
    }
}
