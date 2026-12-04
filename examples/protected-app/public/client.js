// The browser side: fetch a CSRF token, then send it with every
// state-changing request. Logging in starts a new session, which makes the
// old token invalid, so a 403 gets one retry with a fresh token.
// (@websec-kit/frontend's secureFetch does all this for you; see the README.)
/** @type {string | undefined} */
let token;

/** @param {boolean} [refresh] @returns {Promise<string>} */
async function csrfToken(refresh = false) {
  if (token === undefined || refresh) {
    const reply = await fetch("/csrf-token", { credentials: "same-origin" });
    token = /** @type {{ csrfToken: string }} */ (await reply.json()).csrfToken;
  }
  return token;
}

/** @param {string} path @param {unknown} data @param {boolean} refresh */
async function send(path, data, refresh) {
  return fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json", "x-csrf-token": await csrfToken(refresh) },
    body: JSON.stringify(data),
  });
}

/**
 * POSTs JSON with the CSRF token.
 * @param {string} path @param {unknown} data @returns {Promise<Response>}
 */
export async function post(path, data) {
  const reply = await send(path, data, false);
  return reply.status === 403 ? send(path, data, true) : reply;
}
