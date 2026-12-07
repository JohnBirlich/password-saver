package io.github.johnbirlich.passwordsaver;

import java.io.*;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Encrypted vault. No Android imports, so it can be tested on a plain JVM.
 * File layout: version (1) | salt (16) | iv (12) | AES-256-GCM ciphertext.
 * The key comes from the master password through PBKDF2-HMAC-SHA256.
 */
public final class Vault {
    public static final class Entry {
        public String name, login, password, url, note;
        public Entry(String name, String login, String password) {
            this(name, login, password, "", "");
        }

        public Entry(String name, String login, String password, String url, String note) {
            this.url = url;
            this.note = note;
            this.name = name;
            this.login = login;
            this.password = password;
        }
    }

    private static final byte VERSION = 2; // 1 had no url and note
    private static final int ITERATIONS = 600_000, SALT = 16, IV = 12, HEADER = 1 + SALT + IV;
    private static final SecureRandom RANDOM = new SecureRandom();

    public final List<Entry> entries = new ArrayList<>();
    private final SecretKey key;
    private final byte[] salt;

    private Vault(SecretKey key, byte[] salt) {
        this.key = key;
        this.salt = salt;
    }

    public static Vault create(char[] password) throws GeneralSecurityException {
        byte[] salt = new byte[SALT];
        RANDOM.nextBytes(salt);
        return new Vault(derive(password, salt), salt);
    }

    public static Vault open(byte[] data, char[] password) throws GeneralSecurityException, IOException {
        if (data.length < HEADER || data[0] < 1 || data[0] > VERSION) throw new IOException("Unknown vault format");
        byte[] salt = Arrays.copyOfRange(data, 1, 1 + SALT);
        Vault vault = new Vault(derive(password, salt), salt);
        byte version = data[0];
        Cipher cipher = vault.cipher(Cipher.DECRYPT_MODE, Arrays.copyOfRange(data, 1 + SALT, HEADER), version);
        byte[] plain = cipher.doFinal(data, HEADER, data.length - HEADER);
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain))) {
            for (int n = in.readInt(); n > 0; n--) {
                Entry e = new Entry(in.readUTF(), in.readUTF(), in.readUTF());
                if (version >= 2) {
                    e.url = in.readUTF();
                    e.note = in.readUTF();
                }
                vault.entries.add(e);
            }
        }
        return vault;
    }

    public byte[] seal() throws GeneralSecurityException, IOException {
        ByteArrayOutputStream plain = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(plain)) {
            out.writeInt(entries.size());
            for (Entry e : entries) {
                out.writeUTF(e.name);
                out.writeUTF(e.login);
                out.writeUTF(e.password);
                out.writeUTF(e.url);
                out.writeUTF(e.note);
            }
        }
        byte[] iv = new byte[IV];
        RANDOM.nextBytes(iv); // new IV on every save
        byte[] encrypted = cipher(Cipher.ENCRYPT_MODE, iv, VERSION).doFinal(plain.toByteArray());
        return ByteBuffer.allocate(HEADER + encrypted.length)
                .put(VERSION).put(salt).put(iv).put(encrypted).array();
    }

    public static String generatePassword(int length) {
        String chars = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+?";
        StringBuilder result = new StringBuilder(length);
        for (int i = 0; i < length; i++) result.append(chars.charAt(RANDOM.nextInt(chars.length())));
        return result.toString();
    }

    private Cipher cipher(int mode, byte[] iv, byte version) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(128, iv));
        cipher.updateAAD(new byte[] {version});
        return cipher;
    }

    private static SecretKey derive(char[] password, byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, 256);
        try {
            byte[] raw = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return new SecretKeySpec(raw, "AES");
        } finally {
            spec.clearPassword();
        }
    }
}
