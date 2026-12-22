# OpenRusty credential handling

## Credential policies

The Settings page exposes three global authentication policies:

- **Ask every time**: credentials are used for the current OpenVPN authentication request and are not retained by OpenRusty.
- **Remember for this session**: credentials are retained in the VPN worker's process memory until OpenRusty exits. The owned username/password buffers are zeroized when dropped; they are not memory-locked.
- **Remember securely**: the username/password pair is stored as one item in the user's desktop Secret Service. The item is namespaced by the stable VPN profile UUID, so profiles do not share credentials.

The default is **Ask every time**. Changing from secure storage to Ask every time attempts to delete saved items for all currently imported profiles. Removing a profile also attempts to delete its keyring item.

## Storage boundary

Credentials are never written to `profiles.json`, `preferences.json`, command-line arguments, or OpenRusty logs. The persistent backend is the Linux Secret Service through the `keyring` crate's synchronous Secret Service implementation. GNOME Keyring or another Secret Service provider must be running and unlocked.

If Secret Service is unavailable or locked, secure mode reports an error and does not fall back to a plaintext file. An unavailable keyring must be fixed by the user before secure-mode authentication can continue.

## Memory and process boundary

Credential strings are wrapped in zeroizing owners and are not `Clone`. The management commands are built in zeroizing temporary buffers and are never logged. Zeroization is best-effort memory hygiene; it cannot erase copies made by external libraries, the operating system, swap, or a debugger. OpenVPN itself necessarily receives the credential over its local management socket.

## Current limitations

- The policy is global, while each saved Secret Service item is profile-specific.
- Private-key passphrases and interactive OTP/challenge responses are not persisted.
- The Credential Manager can remove saved entries. To replace a username/password, remove the entry and reconnect; OpenRusty will prompt again and save the new pair if secure mode is selected.
- Secret Service items for profiles that were removed outside OpenRusty may remain orphaned; the desktop keyring's own credential viewer can remove them.
