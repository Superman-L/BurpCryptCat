package burp.script;

/**
 * 脚本一次执行的结果。
 */
public final class ScriptOutcome {

    /** 新 Body（null = 不改 Body） */
    public final byte[] body;
    /** 新 URL（null = 不改 URL）；脚本里 {@code ctx.url = ...} 或 return {"url": ...} 都会到这里 */
    public final String url;
    /** 说明，进日志用 */
    public final String detail;
    /** 是否是"失败"（脚本报错/超时），失败时一定不改动 */
    public final boolean failed;

    private ScriptOutcome(byte[] body, String url, String detail, boolean failed) {
        this.body = body;
        this.url = url;
        this.detail = detail;
        this.failed = failed;
    }

    public static ScriptOutcome unchanged(String why) {
        return new ScriptOutcome(null, null, why, false);
    }

    public static ScriptOutcome changed(byte[] body, String detail) {
        return new ScriptOutcome(body, null, detail, false);
    }

    /** Body / URL 任一变（或都变）都算改动。 */
    public static ScriptOutcome changed(byte[] body, String url, String detail) {
        return new ScriptOutcome(body, url, detail, false);
    }

    public static ScriptOutcome failed(String why) {
        return new ScriptOutcome(null, null, why, true);
    }

    /** Body 或 URL 至少有一项变化。 */
    public boolean changed() {
        return body != null || url != null;
    }

    public boolean bodyChanged() {
        return body != null;
    }

    public boolean urlChanged() {
        return url != null;
    }
}
