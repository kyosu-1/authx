// パスキーでのサインアップ・ログイン（ブラウザ側）。
//
// WebAuthn Level 3 の JSON 変換 API を使う。
//   - PublicKeyCredential.parseCreationOptionsFromJSON()（§5.1.8）
//   - PublicKeyCredential.parseRequestOptionsFromJSON()（§5.1.9）
//   - PublicKeyCredential.prototype.toJSON()（§5.1）
// これらがあれば、base64url とバイナリの変換を自分で書かなくてよい。
// en: Passkey sign-up and login (browser side).
// en:
// en: Uses the JSON conversion APIs of WebAuthn Level 3.
// en:   - PublicKeyCredential.parseCreationOptionsFromJSON() (§5.1.8)
// en:   - PublicKeyCredential.parseRequestOptionsFromJSON() (§5.1.9)
// en:   - PublicKeyCredential.prototype.toJSON() (§5.1)
// en: With these, you do not need to write the base64url and binary conversion yourself.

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
// en: Sign up (or, if already logged in, add a passkey to that account).
export async function registerPasskey(username) {
  // サーバーは {"publicKey": {...}} を返す（PublicKeyCredentialCreationOptionsJSON）
  // en: The server returns {"publicKey": {...}} (PublicKeyCredentialCreationOptionsJSON)
  const { publicKey } = await postJSON("/passkey/register/begin", { username });
  const credential = await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(publicKey),
  });
  // toJSON() は RegistrationResponseJSON を返す。バイナリはすべて base64url 文字列になっている
  // en: toJSON() returns a RegistrationResponseJSON. All binary values are already base64url strings
  return postJSON("/passkey/register/finish", credential.toJSON());
}
// #endregion signup

let conditionalRequest = null;

// #region signin
// 「パスキーでログイン」ボタン。モーダルの選択画面が出る。
// en: The "Log in with a passkey" button. A modal selection screen appears.
export async function signInWithPasskey() {
  // 待機中の conditional なリクエストがあれば先に中止する（主要なブラウザは、同時に複数の get() を受け付けない）
  // en: Abort any pending conditional request first (major browsers do not accept multiple get() calls at the same time)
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
// en: Offers passkeys as autofill candidates in the user name field (conditional mediation).
// en: The input field needs autocomplete="username webauthn" (§5.1.4.1).
// en: The Promise does not resolve until the user picks a candidate.
export async function startConditionalUI() {
  if (!supportsPasskeyJSON()) return null;
  // §5.1.4: conditional mediation を使う前に、対応しているか確かめるべき（SHOULD）
  // en: §5.1.4: before using conditional mediation, check whether it is supported (SHOULD)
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
    if (err.name === "AbortError") return null; // ボタンでのログインに切り替えた // en: switched to login with the button
    throw err;
  }
}
// #endregion conditional
