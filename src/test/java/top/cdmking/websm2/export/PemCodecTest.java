package top.cdmking.websm2.export;

import org.junit.jupiter.api.Test;
import top.cdmking.websm2.crypto.CryptoException;
import top.cdmking.websm2.vault.VaultTestSupport;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** PEM 解析/生成的容错（计划 7.8 / 8.3）。 */
class PemCodecTest {

    @Test
    void publicKeyPemRoundTrip() {
        String pem = PemCodec.publicKeyPem(VaultTestSupport.SPKI_A);
        assertTrue(pem.startsWith("-----BEGIN PUBLIC KEY-----\n"));
        assertTrue(pem.endsWith("-----END PUBLIC KEY-----\n"));
        assertArrayEquals(VaultTestSupport.SPKI_A, PemCodec.singleDer(pem, PemCodec.LABEL_PUBLIC_KEY));
    }

    @Test
    void privateKeyPemRoundTrip() {
        String pem = PemCodec.privateKeyPem(VaultTestSupport.PKCS8_A);
        assertTrue(pem.contains("BEGIN PRIVATE KEY"));
        assertArrayEquals(VaultTestSupport.PKCS8_A, PemCodec.singleDer(pem, PemCodec.LABEL_PRIVATE_KEY));
        assertTrue(PemCodec.containsPrivateKey(pem));
        assertFalse(PemCodec.containsEncryptedPrivateKey(pem));
    }

    @Test
    void toleratesCrlfBomExtraTextAndWhitespace() {
        String pem = PemCodec.publicKeyPem(VaultTestSupport.SPKI_A);
        String messy = "\uFEFF说明文字\r\n\r\n" + pem.replace("\n", "\r\n")
                + "\r\n多余的尾巴文字\r\n";
        List<PemCodec.Block> blocks = PemCodec.parseAll(messy);
        assertEquals(1, blocks.size());
        assertArrayEquals(VaultTestSupport.SPKI_A, blocks.get(0).der());
    }

    @Test
    void toleratesMissingEndMarker() {
        String pem = PemCodec.publicKeyPem(VaultTestSupport.SPKI_A);
        String body = pem.substring(pem.indexOf('\n') + 1, pem.indexOf("-----END"));
        String missingEnd = "-----BEGIN PUBLIC KEY-----\n" + body + "\n# 没有 END";
        List<PemCodec.Block> blocks = PemCodec.parseAll(missingEnd);
        assertEquals(1, blocks.size());
        assertArrayEquals(VaultTestSupport.SPKI_A, blocks.get(0).der());
    }

    @Test
    void pairPemContainsBothBlocksAndComments() {
        String pair = PemCodec.pairPem("张三", "aabbccdd", VaultTestSupport.SPKI_A,
                VaultTestSupport.PKCS8_A);
        assertTrue(pair.contains("# 别名：张三"));
        List<PemCodec.Block> blocks = PemCodec.parseAll(pair);
        assertEquals(2, blocks.size());
        assertNotNull(PemCodec.findBlock(blocks, PemCodec.LABEL_PUBLIC_KEY));
        assertNotNull(PemCodec.findBlock(blocks, PemCodec.LABEL_PRIVATE_KEY));
        assertTrue(PemCodec.containsPrivateKey(pair));
        assertFalse(PemCodec.containsEncryptedPrivateKey(pair));
    }

    @Test
    void detectsEncryptedPrivateKey() {
        String encrypted = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nZm9v\n"
                + "-----END ENCRYPTED PRIVATE KEY-----\n";
        assertTrue(PemCodec.containsEncryptedPrivateKey(encrypted));
        assertTrue(PemCodec.containsPrivateKey(encrypted));
        assertTrue(PemCodec.parseAll(encrypted).get(0).isEncryptedPrivateKey());
    }

    @Test
    void compactPemParsesBack() {
        String compact = PemCodec.compact(PemCodec.LABEL_PUBLIC_KEY, VaultTestSupport.SPKI_B);
        assertArrayEquals(VaultTestSupport.SPKI_B,
                PemCodec.singleDer(compact, PemCodec.LABEL_PUBLIC_KEY));
    }

    @Test
    void invalidOrEmptyInputRejected() {
        assertTrue(PemCodec.parseAll("没有任何块").isEmpty());
        assertTrue(PemCodec.parseAll("").isEmpty());
        String damaged = "-----BEGIN PUBLIC KEY-----\n!!!!\n-----END PUBLIC KEY-----\n";
        assertTrue(PemCodec.parseAll(damaged).isEmpty());
        assertEquals("invalid_pem", assertThrows(CryptoException.class,
                () -> PemCodec.singleDer("没有块", PemCodec.LABEL_PUBLIC_KEY)).code());
        assertEquals("invalid_pem", assertThrows(CryptoException.class,
                () -> PemCodec.encode(PemCodec.LABEL_PUBLIC_KEY, new byte[0])).code());
    }

    @Test
    void labelsAreCaseInsensitive() {
        String lower = """
                -----begin public key-----
                """ + java.util.Base64.getMimeEncoder().encodeToString(VaultTestSupport.SPKI_A) + """
                -----end public key-----
                """;
        assertEquals(PemCodec.LABEL_PUBLIC_KEY,
                PemCodec.parseAll(lower).get(0).label());
        assertArrayEquals(VaultTestSupport.SPKI_A,
                PemCodec.singleDer(lower, PemCodec.LABEL_PUBLIC_KEY));
    }
}
