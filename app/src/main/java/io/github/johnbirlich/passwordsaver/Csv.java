package io.github.johnbirlich.passwordsaver;

import java.io.IOException;
import java.net.URI;
import java.util.*;

/** Reads and writes the CSV files used by Edge, Chrome, Firefox and Bitwarden. */
public final class Csv {
    public static final class Result {
        public int added, skipped;
    }

    private static final int MAX_FIELD = 16_000; // stays within the vault's per-field limit

    /** Appends new entries from the text to the list. Existing entries are never changed. */
    public static Result merge(List<Vault.Entry> entries, String text) throws IOException {
        if (text.startsWith("﻿")) text = text.substring(1);
        int end = text.indexOf('\n');
        String first = end < 0 ? text : text.substring(0, end);
        // Excel with a Russian locale saves with semicolons.
        List<List<String>> rows = parse(text, first.contains(";") && !first.contains(",") ? ';' : ',');
        if (rows.isEmpty()) throw new IOException("Empty file");
        List<String> header = new ArrayList<>();
        for (String h : rows.get(0)) header.add(h.trim().toLowerCase(Locale.ROOT));
        int name = column(header, "name", "title");
        int url = column(header, "url", "website", "login_uri");
        int login = column(header, "username", "login_username", "login");
        int password = column(header, "password", "login_password");
        int note = column(header, "note", "notes", "comments");
        if (password < 0) throw new IOException("No password column");

        Set<List<String>> known = new HashSet<>();
        for (Vault.Entry e : entries) known.add(Arrays.asList(e.name, e.login, e.password, e.url, e.note));
        Result result = new Result();
        for (List<String> row : rows.subList(1, rows.size())) {
            String u = get(row, url), l = get(row, login), p = get(row, password), n = get(row, note);
            String title = get(row, name);
            if (title.isEmpty()) title = host(u);
            if (title.isEmpty()) title = l;
            boolean tooLong = false;
            for (String value : row) tooLong |= value.length() > MAX_FIELD;
            if (tooLong || (p.isEmpty() && l.isEmpty()) || !known.add(Arrays.asList(title, l, p, u, n))) {
                result.skipped++;
                continue;
            }
            entries.add(new Vault.Entry(title, l, p, u, n));
            result.added++;
        }
        return result;
    }

    public static String write(List<Vault.Entry> entries) {
        StringBuilder out = new StringBuilder("name,url,username,password,note\r\n");
        for (Vault.Entry e : entries) {
            String[] values = {e.name, e.url, e.login, e.password, e.note};
            for (int i = 0; i < values.length; i++) {
                if (i > 0) out.append(',');
                out.append('"').append(values[i].replace("\"", "\"\"")).append('"');
            }
            out.append("\r\n");
        }
        return out.toString();
    }

    private static List<List<String>> parse(String text, char separator) throws IOException {
        List<List<String>> rows = new ArrayList<>();
        List<String> row = new ArrayList<>();
        StringBuilder value = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quoted) {
                if (c != '"') value.append(c);
                else if (i + 1 < text.length() && text.charAt(i + 1) == '"') value.append(text.charAt(++i));
                else quoted = false;
            } else if (c == '"' && value.length() == 0) {
                quoted = true;
            } else if (c == separator) {
                row.add(value.toString());
                value.setLength(0);
            } else if (c == '\n' || c == '\r') {
                if (!row.isEmpty() || value.length() > 0) {
                    row.add(value.toString());
                    rows.add(row);
                    row = new ArrayList<>();
                    value.setLength(0);
                }
            } else {
                value.append(c);
            }
        }
        if (quoted) throw new IOException("Unclosed quote");
        if (!row.isEmpty() || value.length() > 0) {
            row.add(value.toString());
            rows.add(row);
        }
        return rows;
    }

    private static int column(List<String> header, String... names) {
        for (String n : names) if (header.contains(n)) return header.indexOf(n);
        return -1;
    }

    private static String get(List<String> row, int index) {
        return index >= 0 && index < row.size() ? row.get(index) : "";
    }

    private static String host(String url) {
        try {
            String host = URI.create(url.trim()).getHost();
            return host == null ? url : host;
        } catch (IllegalArgumentException e) {
            return url;
        }
    }
}
