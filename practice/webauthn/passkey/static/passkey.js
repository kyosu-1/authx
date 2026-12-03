// パスキーでのサインアップ・ログイン（ブラウザ側）。
//
// WebAuthn Level 3 の JSON 変換 API を使う。
//   - PublicKeyCredential.parseCreationOptionsFromJSON()（§5.1.8）
//   - PublicKeyCredential.parseRequestOptionsFromJSON()（§5.1.9）
//   - PublicKeyCredential.prototype.toJSON()（§5.1）
// これらがあれば、base64url とバイナリの変換を自分で書かなくてよい。

// #region support
export function supportsPasskeyJSON() {
  return (
    typeof PublicKeyCredential !== "undefined" &&
    typeof PublicKeyCredential.parseCreationOptionsFromJSON === "function" &&
    typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function"
  );
}
// #endregion support

async function postJSON(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) {
    throw new Error(`${res.status} ${(await res.text()).trim()}`);
  }
  return res.json();
}

// #region signup
// サインアップ（ログイン済みなら、そのアカウントへのパスキー追加）。
export async function registerPasskey(username) {
  // サーバーは {"publicKey": {...}} を返す（PublicKeyCredentialCreationOptionsJSON）
  const { publicKey } = await postJSON("/passkey/register/begin", { username });
  const credential = await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(publicKey),
  });
  // toJSON() は RegistrationResponseJSON を返す。バイナリはすべて base64url 文字列になっている
  return postJSON("/passkey/register/finish", credential.toJSON());
}
// #endregion signup

let conditionalRequest = null;

// #region signin
// 「パスキーでログイン」ボタン。モーダルの選択画面が出る。
export async function signInWithPasskey() {
  // 待機中の conditional なリクエストがあれば先に中止する（主要なブラウザは、同時に複数の get() を受け付けない）
  conditionalRequest?.abort();
  const { publicKey } = await postJSON("/passkey/login/begin");
  const credential = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(publicKey),
  });
  return postJSON("/passkey/login/finish", credential.toJSON());
}
// #endregion signin

// #region conditional
// ユーザー名欄の自動入力候補にパスキーを出す（conditional mediation）。
// 入力欄には autocomplete="username webauthn" が必要（§5.1.4.1）。
// ユーザーが候補を選ぶまで Promise は解決しない。
export async function startConditionalUI() {
  if (!supportsPasskeyJSON()) return null;
  // §5.1.4: conditional mediation を使う前に、対応しているか確かめるべき（SHOULD）
  if (!(await PublicKeyCredential.isConditionalMediationAvailable?.())) return null;

  const { publicKey, mediation } = await postJSON("/passkey/login/begin?mediation=conditional");
  conditionalRequest = new AbortController();
  try {
    const credential = await navigator.credentials.get({
      mediation, // "conditional"
      publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(publicKey),
      signal: conditionalRequest.signal,
    });
    return await postJSON("/passkey/login/finish", credential.toJSON());
  } catch (err) {
    if (err.name === "AbortError") return null; // ボタンでのログインに切り替えた
    throw err;
  }
}
// #endregion conditional
