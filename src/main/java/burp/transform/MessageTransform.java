package burp.transform;

import burp.config.Profile;
import burp.crypto.Codec;
import burp.script.ScriptCall;
import burp.script.ScriptOutcome;
import burp.script.ScriptRuntime;
import burp.script.ScriptStage;

import java.nio.charset.Charset;
import java.util.List;

/**
 * 统一入口：按方案的「加解密方式」把一个阶段的 Body 交给内置算法或脚本处理。
 *
 * <p>四个阶段与脚本四接口一一对应：</p>
 * <pre>
 *   REQUEST_DECRYPT  (Proxy 收到请求)      → clientToBurp   / 内置·解密
 *   REQUEST_ENCRYPT  (Proxy 放行请求)      → burpToServer   / 内置·加密
 *   RESPONSE_DECRYPT (Proxy 收到响应)      → serverToBurp   / 内置·解密
 *   RESPONSE_ENCRYPT (Proxy 回写响应)      → burpToClient   / 内置·加密
 * </pre>
 */
public final class MessageTransform {

    private MessageTransform() {
    }

    public static TransformResult apply(Profile profile, ScriptStage stage, String url, String method,
                                        List<String> headers, byte[] body) {
        if (profile == null || stage == null) {
            return TransformResult.skipped("缺少方案");
        }
        if (profile.isScript()) {
            return script(profile, stage, url, method, headers, body);
        }
        return stage.builtinEncrypt()
                ? BodyTransformer.encrypt(profile, body)
                : BodyTransformer.decrypt(profile, body);
    }

    /* ==================== 脚本方式 ==================== */

    private static TransformResult script(Profile profile, ScriptStage stage, String url, String method,
                                          List<String> headers, byte[] body) {
        Charset cs = Codec.charset(profile.charset);
        ScriptCall call = new ScriptCall(stage, url, method, stage.isRequest(), headers, body, cs,
                profile.name);
        ScriptOutcome out = ScriptRuntime.run(profile, stage, call);

        if (out.failed) {
            return TransformResult.failed(out.detail);
        }
        if (!out.changed()) {
            return TransformResult.skipped(out.detail);
        }
        // 只有请求方向的脚本才可能改 URL（响应没有 URL 可改）
        String newUrl = stage.isRequest() && out.urlChanged() ? out.url : null;
        if (out.bodyChanged() && stage.builtinEncrypt()) {
            // 发往目标方向：脚本产出的是密文
            return TransformResult.encrypted(out.body, Codec.preview(new String(body, cs), 200)).withUrl(newUrl);
        }
        if (out.bodyChanged()) {
            return TransformResult.decrypted(out.body, Codec.preview(new String(out.body, cs), 200)).withUrl(newUrl);
        }
        // 只改了 URL（Body 原样）：单独记一种结果，否则会被当成"跳过"
        // 而不进明文查看器，用户看到的就是"配了脚本却没有任何流量"。
        // plaintext 放新 URL，明细里就能直接看到补上的 sign。
        if (newUrl != null) {
            return TransformResult.of(TransformResult.Kind.URL_CHANGED, newUrl, "Body 未变")
                    .withUrl(newUrl);
        }
        // 响应阶段的 URL 改动按约定忽略：Body 也没变就是没改动
        return TransformResult.skipped(out.detail == null ? "脚本未改动 Body / URL" : out.detail);
    }
}
