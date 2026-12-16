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

function parseCreationOptions(creation) {
    const options = creation.publicKey;

    // Preferred: native JSON-to-WebAuthn conversion.
    if (typeof PublicKeyCredential.parseCreationOptionsFromJSON ===
        "function") {
        return PublicKeyCredential.parseCreationOptionsFromJSON(options);
    }

    // Compatibility fallback.
    const result = {
        ...options,
        challenge: base64URLToBytes(options.challenge),
        user: {
            ...options.user,
            id: base64URLToBytes(options.user.id)
        }
    };

    if (options.excludeCredentials) {
        result.excludeCredentials = options.excludeCredentials.map(item => ({
            ...item,
            id: base64URLToBytes(item.id)
        }));
    }

    return result;
}

function serializeCredential(credential) {
    const response = credential.response;

    const result = {
        id: credential.id,
        rawId: bytesToBase64URL(credential.rawId),
        type: credential.type,

        response: {
            clientDataJSON: bytesToBase64URL(response.clientDataJSON),
            attestationObject: bytesToBase64URL(response.attestationObject)
        },

        clientExtensionResults: credential.getClientExtensionResults()
    };

    if (credential.authenticatorAttachment) {
        result.authenticatorAttachment =
            credential.authenticatorAttachment;
    }

    if (typeof response.getTransports === "function") {
        result.response.transports = response.getTransports();
    }

    return result;
}

async function startEnrollment() {
    const status = document.getElementById("status");

    // Read the invitation from the fragment.
    const token = window.location.hash.substring(1);

    // Remove it immediately from the address bar and history.
    history.replaceState(null, "", window.location.pathname);

    if (!token) {
        status.textContent = "Missing registration invitation.";
        return;
    }

    try {
        status.textContent = "Preparing passkey registration...";

        // Exchange the invitation for WebAuthn creation options.
        const startResponse = await fetch("/api/enroll/start", {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ token })
        });

        if (!startResponse.ok) {
            throw new Error("Invitation rejected: " +
                await startResponse.text());
        }

        const creation = await startResponse.json();
        const publicKey = parseCreationOptions(creation);

        status.textContent = "Waiting for passkey authentication...";

        // Invoke the native authenticator UI (Touch ID, security key, etc.).
        const credential = await navigator.credentials.create({
            publicKey
        });

        if (!credential) {
            throw new Error("No credential was created.");
        }

        status.textContent = "Verifying passkey registration...";

        // Submit the attestation response.
        const finishResponse = await fetch("/api/enroll/finish", {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(serializeCredential(credential))
        });

        if (!finishResponse.ok) {
            throw new Error("Registration failed: " +
                await finishResponse.text());
        }

        const result = await finishResponse.json();

        if (!result.ok) {
            throw new Error("Registration was not completed.");
        }

        status.textContent = "Passkey successfully registered!";

    } catch (err) {
        console.error("Enrollment failed:", err);

        if (err.name === "NotAllowedError") {
            status.textContent =
                "Passkey registration was cancelled or not allowed.";
        } else {
            status.textContent = "Registration failed: " + err.message;
        }
    }
}

document.addEventListener("DOMContentLoaded", startEnrollment);
