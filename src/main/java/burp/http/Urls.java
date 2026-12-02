package burp.http;

/**
 * URL 小工具：把脚本返回的完整 URL 变成可以应用到报文上的 path?query。
 *
 * <p>脚本里改 URL（{@code ctx.url = ...} 或 {@code return {"url": ...}}）只取
 * scheme/host 之后的 **path + query** 部分应用到原报文，协议、主机、端口保持不变
 * （绝大多数签名场景只是往 query 里补 sign / udid / reqId）。</p>
 */
public final class Urls {

    private Urls() {
    }

    /**
     * 取 URL 的 path + query（不含 scheme/host，不含 #fragment）。没有 path 时返回 "/"。
     *
     * <pre>
     *   https://a.com/api/login?id=1   → /api/login?id=1
     *   https://a.com:8443/x           → /x
     *   https://a.com                  → /
     *   https://a.com?x=1              → /?x=1
     * </pre>
     */
    public static String pathAndQuery(String url) {
        if (url == null) {
            return "";
        }
        String u = url.trim();
        if (u.isEmpty()) {
            return "";
        }
        int hash = u.indexOf('#');
        if (hash >= 0) {
            u = u.substring(0, hash);
        }
        int scheme = u.indexOf("://");
        String rest;
        if (scheme >= 0) {
            int start = scheme + 3;
            int slash = u.indexOf('/', start);
            rest = slash < 0 ? "/" : u.substring(slash);
            if (slash < 0) {
                // 没有 path，可能带 query
                int q = u.indexOf('?', start);
                if (q >= 0) {
                    rest = "/" + u.substring(q);
                }
            }
        } else {
            rest = u.startsWith("/") ? u : "/" + u;
        }
        return rest.isEmpty() ? "/" : rest;
    }
}
