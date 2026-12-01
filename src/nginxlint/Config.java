package nginxlint;

import java.util.ArrayList;
import java.util.List;

/**
 * Reads nginx config text into a tree of directives.
 *
 * nginx syntax is small: a directive is words ending in ';', or words followed
 * by a '{ ... }' block. '#' starts a comment. Words can be quoted. That is all
 * we need, so a hand-written tokenizer is simpler than a parser library.
 */
public final class Config {

    /** One directive, e.g. "listen 443 ssl;" or "location /x { ... }". */
    public static final class Directive {
        public final String name;
        public final List<String> args;
        public final int line;
        public final Directive parent;
        /** null for a simple directive, a list (maybe empty) for a block. */
        public List<Directive> children;

        Directive(String name, List<String> args, int line, Directive parent) {
            this.name = name;
            this.args = args;
            this.line = line;
            this.parent = parent;
        }

        public boolean isBlock() {
            return children != null;
        }

        /** Direct children with this name, in file order. */
        public List<Directive> find(String wanted) {
            List<Directive> out = new ArrayList<>();
            if (children != null) {
                for (Directive d : children) {
                    if (d.name.equals(wanted)) out.add(d);
                }
            }
            return out;
        }

        public String arg(int i) {
            return i < args.size() ? args.get(i) : "";
        }
    }

    /** Thrown for broken syntax; carries the line so the user can find it. */
    public static final class ParseException extends Exception {
        public ParseException(int line, String msg) {
            super("line " + line + ": " + msg);
        }
    }

    private record Token(String text, boolean quoted, int line) {}

    private Config() {}

    /** Parses the whole file. The root is a fake block named "main". */
    public static Directive parse(String text) throws ParseException {
        List<Token> tokens = tokenize(text);
        Directive root = new Directive("main", List.of(), 0, null);
        root.children = new ArrayList<>();

        Directive current = root;
        List<String> words = new ArrayList<>();
        int startLine = 0;
        for (Token t : tokens) {
            // Quoted ";" is a value, not the end of a directive, so check quoted first.
            String s = t.quoted ? null : t.text;
            if (";".equals(s) || "{".equals(s)) {
                if (words.isEmpty()) throw new ParseException(t.line, "unexpected '" + s + "'");
                Directive d = new Directive(words.get(0),
                        List.copyOf(words.subList(1, words.size())), startLine, current);
                current.children.add(d);
                words.clear();
                if ("{".equals(s)) {
                    d.children = new ArrayList<>();
                    current = d;
                }
            } else if ("}".equals(s)) {
                if (!words.isEmpty()) throw new ParseException(startLine, "missing ';' after '" + words.get(0) + "'");
                if (current == root) throw new ParseException(t.line, "unexpected '}'");
                current = current.parent;
            } else {
                if (words.isEmpty()) startLine = t.line;
                words.add(t.text);
            }
        }
        if (!words.isEmpty()) throw new ParseException(startLine, "missing ';' after '" + words.get(0) + "'");
        if (current != root) throw new ParseException(current.line, "'" + current.name + "' block is never closed");
        return root;
    }

    private static List<Token> tokenize(String text) throws ParseException {
        List<Token> out = new ArrayList<>();
        int line = 1;
        int i = 0;
        int n = text.length();
        while (i < n) {
            char c = text.charAt(i);
            if (c == '\n') {
                line++;
                i++;
            } else if (Character.isWhitespace(c)) {
                i++;
            } else if (c == '#') {
                while (i < n && text.charAt(i) != '\n') i++;
            } else if (c == ';' || c == '{' || c == '}') {
                out.add(new Token(String.valueOf(c), false, line));
                i++;
            } else if (c == '"' || c == '\'') {
                int startLine = line;
                StringBuilder sb = new StringBuilder();
                i++;
                while (true) {
                    if (i >= n) throw new ParseException(startLine, "quote is never closed");
                    char q = text.charAt(i);
                    if (q == c) break;
                    if (q == '\\' && i + 1 < n) {
                        sb.append(text.charAt(i + 1));
                        i += 2;
                        continue;
                    }
                    if (q == '\n') line++;
                    sb.append(q);
                    i++;
                }
                i++;
                out.add(new Token(sb.toString(), true, startLine));
            } else {
                int start = i;
                while (i < n) {
                    char w = text.charAt(i);
                    if (Character.isWhitespace(w) || w == ';' || w == '{' || w == '}') break;
                    i++;
                }
                out.add(new Token(text.substring(start, i), false, line));
            }
        }
        return out;
    }
}
