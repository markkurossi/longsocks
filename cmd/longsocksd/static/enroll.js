
"use strict";

// Enrollment status states:
//   pending  - registration is in progress
//   success  - passkey successfully registered
//   error    - registration failed or was cancelled

function setStatus(message, state = "pending") {
    const status = document.getElementById("status");

    status.textContent = message;
    status.dataset.state = state;
}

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

    // Prefer the browser's native JSON-to-WebAuthn conversion.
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
            clientDataJSON:
                bytesToBase64URL(response.clientDataJSON),

            attestationObject:
                bytesToBase64URL(response.attestationObject)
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

async function readError(response) {
    const message = await response.text();
    return message || `HTTP ${response.status}`;
}

async function startEnrollment() {
    // Read the invitation token from the URL fragment.
    const token = window.location.hash.substring(1);

    // Remove it immediately from the address bar and browser history.
    history.replaceState(null, "", window.location.pathname);

    if (!token) {
        setStatus("Missing registration invitation.", "error");
        return;
    }

    if (!window.isSecureContext || !window.PublicKeyCredential) {
        setStatus(
            "WebAuthn is unavailable. Use a supported browser over HTTPS.",
            "error"
        );
        return;
    }

    try {
        setStatus("Preparing passkey registration...");

        // Exchange the invitation for WebAuthn creation options.
        const startResponse = await fetch("/api/enroll/start", {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "Content-Type": "application/json"
            },
            cache: "no-store",
            body: JSON.stringify({ token })
        });

        if (!startResponse.ok) {
            throw new Error(
                "Invitation rejected: " + await readError(startResponse)
            );
        }

        const creation = await startResponse.json();
        const publicKey = parseCreationOptions(creation);

        setStatus("Waiting for passkey authentication...");

        // Invoke the browser's native authenticator UI.
        const credential = await navigator.credentials.create({
            publicKey
        });

        if (!credential) {
            throw new Error("No credential was created.");
        }

        setStatus("Verifying passkey registration...");

        // Submit the attestation response to the server.
        const finishResponse = await fetch("/api/enroll/finish", {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "Content-Type": "application/json"
            },
            cache: "no-store",
            body: JSON.stringify(serializeCredential(credential))
        });

        if (!finishResponse.ok) {
            throw new Error(
                "Registration failed: " + await readError(finishResponse)
            );
        }

        const result = await finishResponse.json();

        if (!result.ok) {
            throw new Error("Registration was not completed.");
        }

        setStatus("Passkey successfully registered!", "success");

    } catch (err) {
        console.error("Enrollment failed:", err);

        if (err.name === "NotAllowedError") {
            setStatus(
                "Passkey registration was cancelled or not allowed.",
                "error"
            );
        } else if (err.name === "InvalidStateError") {
            setStatus(
                "This passkey may already be registered.",
                "error"
            );
        } else {
            setStatus("Registration failed: " + err.message, "error");
        }
    }
}

document.addEventListener("DOMContentLoaded", startEnrollment);
