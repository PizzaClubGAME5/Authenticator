import argon2 from "argon2-browser";

window.addEventListener("message", (event) => {
  // The sandbox only accepts requests from its embedding extension page.
  if (
    event.source !== window.parent ||
    event.data === null ||
    typeof event.data !== "object" ||
    Array.isArray(event.data)
  ) {
    return;
  }

  const message = event.data as {
    action?: string;
    value?: string;
    salt?: string | Uint8Array;
    hash?: string;
  };

  if (
    (message.action !== "hash" && message.action !== "verify") ||
    typeof message.value !== "string" ||
    message.value.length > 4096
  ) {
    return;
  }

  if (message.action === "hash") {
    if (
      !(typeof message.salt === "string" || message.salt instanceof Uint8Array) ||
      (typeof message.salt === "string" &&
        (message.salt.length < 8 || message.salt.length > 128)) ||
      (message.salt instanceof Uint8Array && message.salt.length > 128)
    ) {
      return;
    }
    Argon.hash(message.value, message.salt).then((hash) => {
      (event.source as Window).postMessage({ response: hash }, event.origin);
    }).catch(() => {
      (event.source as Window).postMessage({ response: null }, event.origin);
    });
  } else if (
    message.action === "verify" &&
    typeof message.hash === "string" &&
    message.hash.length <= 1024
  ) {
    Argon.compareHash(message.hash, message.value)
      .then((result) => {
        (event.source as Window).postMessage({ response: result }, event.origin);
      })
      .catch(() => {
        (event.source as Window).postMessage({ response: false }, event.origin);
      });
  }
});

class Argon {
  static async hash(value: string, salt: string | Uint8Array) {
    const hash = await argon2.hash({
      pass: value,
      salt: salt,
      time: 2,
      mem: 1024 * 19,
      parallelism: 1,
      hashLen: 32,
      type: argon2.ArgonType.Argon2id,
    });

    return hash.encoded;
  }

  static compareHash(hash: string, value: string) {
    return new Promise((resolve: (value: boolean) => void) => {
      argon2
        .verify({
          pass: value,
          encoded: hash,
        })
        .then(() => resolve(true))
        .catch(() => resolve(false));
    });
  }
}
