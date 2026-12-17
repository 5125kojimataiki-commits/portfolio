// Cloudflare Workers：ポートフォリオの簡易アクセス制限
// 認証情報は Cloudflare の Secret に設定します。

const encoder = new TextEncoder();

function errorResponse(message, status, challenge = false) {
  const headers = {
    "Content-Type": "text/plain; charset=UTF-8",
    "Cache-Control": "private, no-store"
  };

  if (challenge) {
    headers["WWW-Authenticate"] = 'Basic realm="Portfolio"';
  }

  return new Response(message, { status, headers });
}

async function serveAsset(request, env) {
  const response = await env.ASSETS.fetch(request);
  const result = new Response(response.body, response);

  // 認証付きページや公開切り替え前の内容を再利用させない。
  result.headers.set("Cache-Control", "private, no-store");
  return result;
}

async function matchesCredentials(provided, expected) {
  const [actualHash, expectedHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(provided)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected))
  ]);

  // Cloudflare Workers のタイミング攻撃対策用比較 API。
  return crypto.subtle.timingSafeEqual(actualHash, expectedHash);
}

export default {
  async fetch(request, env) {
    // 未設定は認証 ON。明示的に false にした場合だけ一般公開。
    const enabled = env.BASIC_AUTH_ENABLED ?? "true";

    if (enabled === "false") {
      return serveAsset(request, env);
    }

    if (enabled !== "true") {
      return errorResponse("Access is not configured.", 503);
    }

    const user = env.BASIC_AUTH_USER;
    const password = env.BASIC_AUTH_PASSWORD;

    // 設定漏れ・空欄・非対応文字があれば非公開のまま停止。
    // ID はコロンを含まない半角の表示可能文字、PW は半角の表示可能文字。
    if (
      typeof user !== "string" ||
      typeof password !== "string" ||
      !/^[!-~]+$/.test(user) ||
      user.includes(":") ||
      !/^[!-~]+$/.test(password)
    ) {
      return errorResponse("Access is not configured.", 503);
    }

    const authorization = request.headers.get("Authorization") ?? "";
    const match = /^Basic +([A-Za-z0-9+/]+={0,2})$/i.exec(authorization);

    if (
      !match ||
      !(await matchesCredentials(match[1], btoa(user + ":" + password)))
    ) {
      return errorResponse("Authentication required.", 401, true);
    }

    return serveAsset(request, env);
  }
};
