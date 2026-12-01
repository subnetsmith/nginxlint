package nginxlint;

import java.util.List;
import java.util.stream.Collectors;

import nginxlint.Config.Directive;
import nginxlint.Rules.Finding;

/** Plain-assert tests, run with "java -ea" so no test library is needed. */
public final class Tests {

    public static void main(String[] args) throws Exception {
        if (!Tests.class.desiredAssertionStatus()) throw new AssertionError("run with java -ea");
        parsesNestedBlocksAndLines();
        quotedSemicolonIsAValue();
        brokenSyntaxIsRejected();
        cleanConfigHasNoFindings();
        flagsOldProtocolsAndWeakCiphers();
        ignoresRemovedCiphers();
        flagsAliasTraversal();
        flagsDroppedHeaders();
        flagsOpenStatusPage();
        serverTokensInheritFromHttp();
        System.out.println("all tests passed");
    }

    static List<String> rules(String conf) throws Exception {
        return Rules.check(Config.parse(conf)).stream().map(Finding::rule).collect(Collectors.toList());
    }

    static void parsesNestedBlocksAndLines() throws Exception {
        Directive root = Config.parse("http {\n  server {\n    listen 80; # web\n  }\n}\n");
        Directive server = root.find("http").get(0).find("server").get(0);
        Directive listen = server.find("listen").get(0);
        assert listen.line == 3 : listen.line;
        assert listen.args.equals(List.of("80"));
        assert listen.parent == server;
    }

    static void quotedSemicolonIsAValue() throws Exception {
        Directive root = Config.parse("add_header X-Test \"a; b\";");
        assert root.find("add_header").get(0).arg(1).equals("a; b");
    }

    static void brokenSyntaxIsRejected() {
        String[] bad = {"http {", "}", "listen 80", "a \"open;", "{ }", "http { listen 80 }"};
        for (String b : bad) {
            try {
                Config.parse(b);
                assert false : "parsed bad input: " + b;
            } catch (Config.ParseException expected) {
                assert expected.getMessage().startsWith("line ");
            }
        }
    }

    static void cleanConfigHasNoFindings() throws Exception {
        String conf = """
                http {
                  server_tokens off;
                  server {
                    listen 443 ssl;
                    ssl_protocols TLSv1.2 TLSv1.3;
                    ssl_ciphers HIGH:!aNULL:!MD5;
                    add_header Strict-Transport-Security "max-age=31536000" always;
                    location /files/ { alias /srv/files/; }
                  }
                }""";
        assert rules(conf).isEmpty() : rules(conf);
    }

    static void flagsOldProtocolsAndWeakCiphers() throws Exception {
        List<String> r = rules("ssl_protocols TLSv1 TLSv1.2; ssl_ciphers HIGH:RC4-SHA:DES-CBC3-SHA;");
        assert r.equals(List.of("ssl-ciphers", "ssl-ciphers", "ssl-protocols")) : r;
    }

    static void ignoresRemovedCiphers() throws Exception {
        assert rules("ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:!RC4:-3DES:!eNULL;").isEmpty();
    }

    static void flagsAliasTraversal() throws Exception {
        assert rules("location /img { alias /srv/img/; }").equals(List.of("alias-traversal"));
        assert rules("location ^~ /img { alias /srv/img/; }").equals(List.of("alias-traversal"));
        assert rules("location /img/ { alias /srv/img/; }").isEmpty();
        // Regex locations capture the path, so the trap does not apply.
        assert rules("location ~ ^/img/(.*)$ { alias /srv/img/$1; }").isEmpty();
    }

    static void flagsDroppedHeaders() throws Exception {
        String conf = """
                server {
                  server_tokens off;
                  add_header X-Frame-Options DENY;
                  add_header X-Content-Type-Options nosniff;
                  location /api { add_header X-Content-Type-Options nosniff; }
                  location / { }
                }""";
        List<Finding> f = Rules.check(Config.parse(conf));
        assert f.size() == 1 : f;
        assert f.get(0).rule().equals("header-dropped");
        assert f.get(0).message().contains("X-Frame-Options");
        assert f.get(0).line() == 5;
    }

    static void flagsOpenStatusPage() throws Exception {
        assert rules("location /status { stub_status; }").equals(List.of("open-status"));
        assert rules("location /status { stub_status; allow 127.0.0.1; deny all; }").isEmpty();
    }

    static void serverTokensInheritFromHttp() throws Exception {
        assert rules("http { server { listen 80; } }").equals(List.of("server-tokens"));
        assert rules("http { server_tokens off; server { listen 80; } }").isEmpty();
        assert rules("http { server_tokens off; server { server_tokens on; } }").equals(List.of("server-tokens"));
    }
}
