package nginxlint;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import nginxlint.Config.Directive;

/** The checks. Each one looks at the directive tree and adds findings. */
public final class Rules {

    public enum Severity { LOW, MEDIUM, HIGH }

    public record Finding(Severity severity, int line, String rule, String message) {}

    // Protocols with known breaks (POODLE, BEAST) or deprecated by RFC 8996.
    private static final Set<String> OLD_PROTOCOLS = Set.of("SSLv2", "SSLv3", "TLSv1", "TLSv1.1");

    // Cipher name fragments that mean no auth, no encryption or a broken algorithm.
    private static final List<String> WEAK_CIPHERS = List.of("RC4", "DES", "MD5", "NULL", "EXPORT", "ANON");

    private Rules() {}

    public static List<Finding> check(Directive root) {
        List<Finding> out = new ArrayList<>();
        walk(root, out);
        out.sort(Comparator.comparingInt(Finding::line).thenComparing(Finding::rule));
        return out;
    }

    private static void walk(Directive d, List<Finding> out) {
        switch (d.name) {
            case "autoindex" -> {
                if (d.arg(0).equals("on")) {
                    out.add(new Finding(Severity.MEDIUM, d.line, "autoindex",
                            "directory listing is on: anyone can see every file in the folder"));
                }
            }
            case "ssl_protocols" -> {
                for (String p : d.args) {
                    if (OLD_PROTOCOLS.contains(p)) {
                        out.add(new Finding(Severity.HIGH, d.line, "ssl-protocols",
                                p + " is allowed; use TLSv1.2 TLSv1.3 only"));
                    }
                }
            }
            case "ssl_ciphers" -> checkCiphers(d, out);
            case "server" -> {
                if (d.isBlock()) checkServer(d, out);
            }
            case "location" -> {
                if (d.isBlock()) checkLocation(d, out);
            }
            default -> { }
        }
        if (d.isBlock()) {
            checkHeaderInheritance(d, out);
            for (Directive c : d.children) walk(c, out);
        }
    }

    private static void checkCiphers(Directive d, List<Finding> out) {
        // One cipher string like "HIGH:!aNULL:RC4-SHA". Parts starting with ! or -
        // remove ciphers, so only the parts that add something can be weak.
        for (String part : d.arg(0).split(":")) {
            if (part.isEmpty() || part.startsWith("!") || part.startsWith("-")) continue;
            String up = part.toUpperCase(Locale.ROOT);
            for (String weak : WEAK_CIPHERS) {
                if (up.contains(weak)) {
                    out.add(new Finding(Severity.HIGH, d.line, "ssl-ciphers",
                            "weak cipher '" + part + "' is enabled"));
                    break;
                }
            }
        }
    }

    private static void checkServer(Directive server, List<Finding> out) {
        // server_tokens defaults to on, so a missing directive counts as on.
        Directive tokens = effective(server, "server_tokens");
        if (tokens == null || !tokens.arg(0).equals("off")) {
            int line = tokens == null ? server.line : tokens.line;
            out.add(new Finding(Severity.LOW, line, "server-tokens",
                    "nginx version is shown in headers and error pages; add 'server_tokens off;'"));
        }

        boolean tls = false;
        for (Directive l : server.find("listen")) {
            if (l.args.contains("ssl") || l.args.contains("quic")) tls = true;
        }
        if (tls && !headerNames(server).contains("strict-transport-security")) {
            out.add(new Finding(Severity.LOW, server.line, "hsts",
                    "HTTPS server without a Strict-Transport-Security header"));
        }
    }

    private static void checkLocation(Directive loc, List<Finding> out) {
        // "location /files { alias /srv/files/; }" lets "/files../secret" map to
        // "/srv/files/../secret": the off-by-slash path traversal. Only plain
        // prefix locations (no modifier, or ^~) behave like this, not regex ones (~, ~*).
        boolean prefix = loc.args.size() == 1 || (loc.args.size() == 2 && loc.arg(0).equals("^~"));
        if (prefix) {
            String path = loc.args.get(loc.args.size() - 1);
            for (Directive a : loc.find("alias")) {
                if (!path.endsWith("/") && a.arg(0).endsWith("/")) {
                    out.add(new Finding(Severity.HIGH, a.line, "alias-traversal",
                            "location '" + path + "' has no trailing slash but alias '" + a.arg(0)
                                    + "' does: '" + path + "../' reaches the parent folder"));
                }
            }
        }

        if (!loc.find("stub_status").isEmpty() && effective(loc, "deny") == null) {
            out.add(new Finding(Severity.MEDIUM, loc.line, "open-status",
                    "stub_status page has no 'deny' rule, so anyone can read it"));
        }
    }

    /**
     * nginx only inherits add_header from the parent when a block has none of its
     * own. So one add_header in a location silently drops every security header
     * set at server level. Flag each header that gets dropped.
     */
    private static void checkHeaderInheritance(Directive block, List<Finding> out) {
        List<Directive> own = block.find("add_header");
        if (own.isEmpty() || block.parent == null) return;
        Directive parentHeaders = nearestWith(block.parent, "add_header");
        if (parentHeaders == null) return;
        Set<String> mine = headerNames(block);
        for (Directive h : parentHeaders.find("add_header")) {
            String name = h.arg(0).toLowerCase(Locale.ROOT);
            if (!mine.contains(name)) {
                out.add(new Finding(Severity.MEDIUM, own.get(0).line, "header-dropped",
                        "'" + String.join(" ", block.name, String.join(" ", block.args)).trim()
                                + "' sets its own add_header, so '" + h.arg(0)
                                + "' from line " + h.line + " no longer applies here"));
            }
        }
    }

    /** Header names (lower case) that apply in this block, following nginx's rule. */
    static Set<String> headerNames(Directive block) {
        Set<String> names = new LinkedHashSet<>();
        Directive from = nearestWith(block, "add_header");
        if (from != null) {
            for (Directive h : from.find("add_header")) names.add(h.arg(0).toLowerCase(Locale.ROOT));
        }
        return names;
    }

    /** The directive that applies here: this block's own, else the closest parent's. */
    static Directive effective(Directive block, String name) {
        Directive from = nearestWith(block, name);
        if (from == null) return null;
        List<Directive> found = from.find(name);
        return found.get(found.size() - 1);
    }

    private static Directive nearestWith(Directive block, String name) {
        for (Directive b = block; b != null; b = b.parent) {
            if (!b.find(name).isEmpty()) return b;
        }
        return null;
    }
}
