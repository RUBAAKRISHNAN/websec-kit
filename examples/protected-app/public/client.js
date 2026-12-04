// The browser side: fetch a CSRF token once, then send it with every
// state-changing request. (@websec-kit/frontend's secureFetch does this for
// you, including the retry; see the README.)
let token;

async function csrfToken() {
  if (token === undefined) {
    const reply = await fetch("/csrf-token", { credentials: "same-origin" });
    token = (await reply.json()).csrfToken;
  }
  return token;
}

export async function post(path, data) {
  return fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json", "x-csrf-token": await csrfToken() },
    body: JSON.stringify(data),
  });
}
