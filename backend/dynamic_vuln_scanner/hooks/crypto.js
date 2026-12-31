// Passive crypto observation. Records algorithm names and key sizes only,
// never keys, plaintext or ciphertext.

function algorithmOnly(args) {
  return { algorithm: String(args[0]) };
}

["javax.crypto.Cipher", "java.security.MessageDigest"].forEach(function (cls) {
  observe("crypto", cls, "getInstance", ["java.lang.String"], algorithmOnly);
  observe("crypto", cls, "getInstance", ["java.lang.String", "java.lang.String"], algorithmOnly);
  observe("crypto", cls, "getInstance", ["java.lang.String", "java.security.Provider"], algorithmOnly);
});

observe("crypto", "javax.crypto.spec.SecretKeySpec", "$init", ["[B", "java.lang.String"], function (args) {
  return {
    algorithm: String(args[1]),
    key_bits: args[0] ? args[0].length * 8 : null
  };
});