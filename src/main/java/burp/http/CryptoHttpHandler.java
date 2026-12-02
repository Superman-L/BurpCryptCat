package burp.http;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.config.AppConfig;
import burp.support.Log;
import burp.transform.CryptoService;
import burp.transform.TransformResult;

/**
 * 全工具 HTTP 处理器（真正"发上线"前的最后一站）。
 *
 * <ul>
 *   <li><b>请求发出前</b>：Body 若是明文 → 加密。
 *       <ul>
 *         <li>Repeater / Intruder / Scanner：让"改完就发"的明文变成密文；</li>
 *         <li><b>Proxy</b>：Proxy 的报文在 {@link CryptoProxyHandler} 收到时已被换成明文，
 *             这一步才加密。放在这里而不是 Proxy 的 ToBeSent，是为了让 Burp 记录的
 *             请求版本停在明文上 —— 请求编辑器的"报文类型"下拉才有
 *             Original request（原始密文）/ Edited request（解密后的明文）可切。</li>
 *       </ul></li>
 *   <li><b>响应收到时</b>：Body 若是密文 → 解密。Repeater / Intruder 的结果面板因此直接显示明文；
 *       Proxy 的响应仍由 {@link CryptoProxyHandler} 处理（那边需要"回写前再加密"）。</li>
 * </ul>
 */
public final class CryptoHttpHandler implements HttpHandler {

    private final CryptoService service;
    private final HandoffCache handoff;

    public CryptoHttpHandler(CryptoService service, HandoffCache handoff) {
        this.service = service;
        this.handoff = handoff;
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
        try {
            ToolType toolType = request.toolSource() == null ? null : request.toolSource().toolType();
            AppConfig.ToolGroup group = ToolGroups.of(toolType);
            if (!service.toolEnabled(group)) {
                return RequestToBeSentAction.continueWith(request);
            }
            byte[] body = bytes(request.body());
            // 没有 Body 的请求（GET 签名、POST 空体）也要能让脚本跑：
            // burpToServer 可能只改 URL（往 query 里补 sign / reqId）。
            if (body.length == 0 && !scriptRule(group, request.url())) {
                return RequestToBeSentAction.continueWith(request);
            }
            if (group == AppConfig.ToolGroup.PROXY) {
                return proxyRequest(request, body);
            }
            TransformResult result = service.process(group, CryptoService.Phase.REQUEST_ENCRYPT,
                    request.method(), request.url(), headerLines(request.headers()), body);
            HttpRequest out = applyResult(request, result);
            if (out != request) {
                Log.debug("[http] " + group + " 请求已处理（加密/签名）：" + request.url());
                return RequestToBeSentAction.continueWith(out);
            }
        } catch (Exception e) {
            Log.error("处理请求时异常（已放行原始报文）", e);
        }
        return RequestToBeSentAction.continueWith(request);
    }

    /**
     * Proxy 请求的加密：收到时 {@link CryptoProxyHandler} 已经把密文换成明文并记了账，
     * 这里把"我们解出来的明文"（含用户在页签里改过的）换回密文再上线。
     */
    private RequestToBeSentAction proxyRequest(HttpRequestToBeSent request, byte[] body) {
        if (!service.config().masterEnabled || !service.config().proxyEnabled) {
            return RequestToBeSentAction.continueWith(request);
        }
        boolean ours = handoff.contains(true, request.url(), body)
                || handoff.isMarkedMessage(true, request.messageId());
        boolean original = handoff.isOriginal(true, request.messageId(), body);
        // 不是我们解出来的明文 → 默认不动；但脚本方式的规则仍要跑，
        // 因为脚本可能只改 URL（例如给 query 补 sign），Body 原样不动。
        if (!ours && !scriptRule(AppConfig.ToolGroup.PROXY, request.url())) {
            return RequestToBeSentAction.continueWith(request);
        }
        TransformResult result = service.process(AppConfig.ToolGroup.PROXY,
                CryptoService.Phase.REQUEST_ENCRYPT, request.method(), request.url(),
                headerLines(request.headers()), body);
        HttpRequest out = request;
        // 「请求回写加密」只关 Body：只改 URL 的签名脚本不受这个开关影响
        if (service.config().proxyReencryptRequest && ours && !original && result.changed()) {
            // 只有"我们解出来的明文"、且不是原件时才换 Body（防止把明文请求二次加密）
            out = out.withBody(ByteArray.byteArray(result.body));
        }
        if (result.urlChanged()) {
            String pathAndQuery = Urls.pathAndQuery(result.url);
            if (!pathAndQuery.isEmpty()) {
                out = out.withPath(pathAndQuery);
            }
        }
        if (out != request) {
            Log.debug("[http] Proxy 请求已处理（HttpHandler）："
                    + (result.urlChanged() ? result.url : request.url()));
            return RequestToBeSentAction.continueWith(out);
        }
        return RequestToBeSentAction.continueWith(request);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
        try {
            ToolType toolType = response.toolSource() == null ? null : response.toolSource().toolType();
            AppConfig.ToolGroup group = ToolGroups.of(toolType);
            if (group == AppConfig.ToolGroup.PROXY) {
                // Proxy 响应由 CryptoProxyHandler 负责（它还要处理"回写客户端前再加密"）
                return ResponseReceivedAction.continueWith(response);
            }
            if (!service.toolEnabled(group)) {
                return ResponseReceivedAction.continueWith(response);
            }
            byte[] body = bytes(response.body());
            if (body.length == 0) {
                return ResponseReceivedAction.continueWith(response);
            }
            String url = response.initiatingRequest() == null ? "" : response.initiatingRequest().url();
            String method = response.initiatingRequest() == null ? "" : response.initiatingRequest().method();
            TransformResult result = service.process(group, CryptoService.Phase.RESPONSE_DECRYPT,
                    method, url, headerLines(response.headers()), body);
            if (result.changed()) {
                Log.debug("[http] " + group + " 响应已解密：" + url);
                return ResponseReceivedAction.continueWith(response.withBody(ByteArray.byteArray(result.body)));
            }
        } catch (Exception e) {
            Log.error("处理响应时异常（已放行原始报文）", e);
        }
        return ResponseReceivedAction.continueWith(response);
    }

    /**
     * 把一次处理结果应用到报文上：Body 有变化换 Body，URL 有变化换成新的 path?query
     * （脚本里 {@code ctx.url = ...} 或 {@code return {"url": ...}} 会走到这里）。
     */
    public static HttpRequest applyResult(HttpRequest request, TransformResult result) {
        if (request == null || result == null) {
            return request;
        }
        HttpRequest out = request;
        if (result.changed()) {
            out = out.withBody(ByteArray.byteArray(result.body));
        }
        if (result.urlChanged()) {
            String pathAndQuery = Urls.pathAndQuery(result.url);
            if (!pathAndQuery.isEmpty()) {
                out = out.withPath(pathAndQuery);
            }
        }
        return out;
    }

    /**
     * 命中的方案是不是脚本/外部命令方式（脚本可能只改 URL，Body 原样不动）。
     *
     * <p>这个判断决定了空 Body 请求（GET）要不要继续往下跑：内置算法对空 Body
     * 无事可做，但脚本可能只是往 query 里补 sign。</p>
     */
    private boolean scriptRule(AppConfig.ToolGroup group, String url) {
        try {
            return burp.transform.TargetResolver.scriptHit(service.config(), group, url, true);
        } catch (Exception e) {
            return false;
        }
    }

    private static byte[] bytes(ByteArray array) {
        return array == null ? new byte[0] : array.getBytes();
    }

    /** Montoya Header → "Name: value" 列表（给脚本用） */
    public static java.util.List<String> headerLines(java.util.List<burp.api.montoya.http.message.HttpHeader> hs) {
        java.util.List<String> out = new java.util.ArrayList<>();
        if (hs != null) {
            for (burp.api.montoya.http.message.HttpHeader h : hs) {
                out.add(h.name() + ": " + (h.value() == null ? "" : h.value()));
            }
        }
        return out;
    }
}
