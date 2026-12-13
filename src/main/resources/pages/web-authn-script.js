        function b64uToBuf(s) {
            s = s.replace(/-/g, '+').replace(/_/g, '/');
            while (s.length % 4) s += '=';
            const bin = atob(s), out = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
            return out.buffer;
        }
        function bufToB64u(buf) {
            const bytes = new Uint8Array(buf);
            let bin = '';
            for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
            return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        }
        function webauthnGetOptions(json) {
            const pk = Object.assign({}, json.publicKey);
            pk.challenge = b64uToBuf(pk.challenge);
            if (pk.allowCredentials) pk.allowCredentials = pk.allowCredentials.map(c => Object.assign({}, c, { id: b64uToBuf(c.id) }));
            return { publicKey: pk };
        }
        function webauthnCreateOptions(json) {
            const pk = Object.assign({}, json.publicKey);
            pk.challenge = b64uToBuf(pk.challenge);
            pk.user = Object.assign({}, pk.user, { id: b64uToBuf(pk.user.id) });
            if (pk.excludeCredentials) pk.excludeCredentials = pk.excludeCredentials.map(c => Object.assign({}, c, { id: b64uToBuf(c.id) }));
            return { publicKey: pk };
        }
        function webauthnCredentialJson(cred) {
            const r = cred.response;
            const out = { type: cred.type, id: cred.id, rawId: bufToB64u(cred.rawId), clientExtensionResults: {},
                response: { clientDataJSON: bufToB64u(r.clientDataJSON) } };
            if (r.attestationObject) out.response.attestationObject = bufToB64u(r.attestationObject);
            if (r.authenticatorData) {
                out.response.authenticatorData = bufToB64u(r.authenticatorData);
                out.response.signature = bufToB64u(r.signature);
                if (r.userHandle) out.response.userHandle = bufToB64u(r.userHandle);
            }
            return out;
        }
