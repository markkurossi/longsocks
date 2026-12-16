"use strict";

function base64URLToBytes(value) {
    const base64 = value
        .replace(/-/g, "+")
        .replace(/_/g, "/");

    const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
    const binary = atob(padded);

    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }

    return bytes;
}

function bytesToBase64URL(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";

    for (const byte of bytes) {
        binary += String.fromCharCode(byte);
    }

    return btoa(binary)
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
}

function parseAssertionOptions(assertion) {
    const options = assertion.publicKey;

    // Preferred browser-native JSON conversion.
    if (typeof PublicKeyCredential.parseRequestOptionsFromJSON ===
        "function") {
        return PublicKeyCredential.parseRequestOptionsFromJSON(options);
    }

    // Compatibility fallback.
    return {
        ...options,
        challenge: base64URLToBytes(options.challenge),

        allowCredentials: (options.allowCredentials || []).map(item => ({
            ...item,
            id: base64URLToBytes(item.id)
        }))
    };
}

function serializeAssertion(credential) {
    const response = credential.response;

    const result = {
        id: credential.id,
        rawId: bytesToBase64URL(credential.rawId),
        type: credential.type,

        response: {
            authenticatorData:
                bytesToBase64URL(response.authenticatorData),

            clientDataJSON:
                bytesToBase64URL(response.clientDataJSON),

            signature:
                bytesToBase64URL(response.signature)
        },

        clientExtensionResults: credential.getClientExtensionResults()
    };

    // Discoverable authentication must return the user handle.
    if (response.userHandle) {
        result.response.userHandle =
            bytesToBase64URL(response.userHandle);
    }

    if (credential.authenticatorAttachment) {
        result.authenticatorAttachment =
            credential.authenticatorAttachment;
    }

    return result;
}

async function login() {
    const button = document.getElementById("login-button");
    const status = document.getElementById("status");

    button.disabled = true;

    try {
        status.textContent = "Preparing passkey authentication...";

        // Begin a discoverable login.
        const startResponse = await fetch("/api/login/start", {
            method: "POST",
            credentials: "same-origin"
        });

        if (!startResponse.ok) {
            throw new Error("Could not start login: " +
                await startResponse.text());
        }

        const assertion = await startResponse.json();
        const publicKey = parseAssertionOptions(assertion);

        status.textContent = "Waiting for passkey authentication...";

        // Invoke the browser's passkey UI.
        const credential = await navigator.credentials.get({
            publicKey
        });

        if (!credential) {
            throw new Error("No credential returned.");
        }

        status.textContent = "Verifying passkey...";

        // Submit the assertion.
        const finishResponse = await fetch("/api/login/finish", {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(serializeAssertion(credential))
        });

        if (!finishResponse.ok) {
            throw new Error("Authentication failed: " +
                await finishResponse.text());
        }

        const result = await finishResponse.json();

        if (!result.ok) {
            throw new Error("Authentication was not completed.");
        }

        status.textContent =
            "Signed in successfully as " + result.display_name + ".";

        // We'll redirect to the statistics page once it is protected
        // by the authentication middleware.
    } catch (err) {
        console.error("Login failed:", err);

        if (err.name === "NotAllowedError") {
            status.textContent =
                "Authentication cancelled or no matching passkey found.";
        } else {
            status.textContent = "Login failed: " + err.message;
        }
    } finally {
        button.disabled = false;
    }
}

document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("login-button")
        .addEventListener("click", login);
});
