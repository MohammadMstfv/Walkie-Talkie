# Walkie-Talkie

## My story

Walkie-Talkie is my personal project: a local voice channel so I can hear and communicate with my roommate without pausing my game.

I built this with help from AI, and I know there are lots of apps like this already. Still, it's more fun to have something of your own. I tried to keep it as simple as possible for now, but maybe I'll improve it and scale it up in the future.

## Features

- Live, two-way push-to-talk voice between a **host** computer and a **user** device.
- Opens the host page in a browser when the executable starts and prints the address to use on the other device.
- Hold **F8** anywhere on the host to talk, or use the on-screen hold-to-talk button.
- Optional shared-password protection. Set it from the host page; users then need the password to connect.
- Browser echo cancellation, noise suppression, and automatic gain control.
- Audio is relayed live. The app has no recording or cloud-service feature.

## Getting started

1. Run `walkie.exe`. Keep its console window open while using the app.
2. The host page opens in your browser. Click **Connect** and allow microphone access.
3. On the other device, open the `https://.../?role=user` address printed in the console. Connect both devices to the same Wi-Fi network.
4. Click **Connect** on the user device and allow microphone access.
5. To add a password, use **Set password** on the host page. Share it with the user device.

The app uses a self-signed HTTPS certificate. Your browser may show a security warning the first time you open it on each device. The certificate files are kept beside the executable so the same certificate can be reused.

The server listens on port `8443` by default. You can change it with `-addr`, for example:

```powershell
.\walkie.exe -addr :9000
```

An optional `-password` argument can set a password at startup. Setting it through the host page is easier; passwords set there apply only until the executable is closed.

## Windows executable icon

The Windows icon is embedded from `walkie.ico` in the checked-in resource file. Build the executable from the repository root to apply it:

```powershell
go build -o walkie.exe .
```

To update the icon, replace `walkie.ico` and regenerate the resource with [go-winres](https://github.com/tc-hib/go-winres):

```powershell
go install github.com/tc-hib/go-winres@v0.3.3
go-winres simply --arch amd64 --icon .\walkie.ico --product-name "Walkie-Talkie" --file-description "Local push-to-talk voice channel" --original-filename walkie.exe
```

## Use cases

- Staying in touch with a roommate while gaming, without switching apps or pausing.
- A simple push-to-talk intercom between two devices on a trusted home network.
- Hands-free replies from the host using the global **F8** key.

## Problems faced and trade-offs

- **Running it outside VS Code — fixed:** I first was running the server using go in the vs code like I was used to, but now the executable starts the server and opens the host page automatically.
- **Browser microphone restrictions — worked around:** browsers require a user gesture and microphone permission, so each device still needs one click on **Connect**.
- **HTTPS and certificate warnings — worked around:** the app creates and reuses a local self-signed certificate. The warning is expected, but only proceed when you opened the Walkie address printed by the app. I could go a little deeper to it, but then it needed more steps for users to setup, which I needed it to be as easy as possible for users. So yeah, just a local key.
- **Changing Wi-Fi or IP addresses — workaround:** the certificate contains the host's network addresses from when it was created. If the host's IP changes and the phone gets a certificate error, close Walkie, delete `cert.pem` and `key.pem` beside the executable, then start it again. The new certificate will need to be accepted.
- **Password setup — fixed with a limitation:** the password can only be set from the host device. It is optional and is not saved across restarts, so a fresh run starts without one unless `-password` is provided.
- **Hotkey conflicts — workaround:** if F8 cannot be registered or conflicts with another app, use the host's on-screen hold-to-talk button. Not the best way, but okay for me now.
- **Network quality and range — accepted for now:** voice quality depends on the Wi-Fi connection. This is a local-network app, not an internet relay service.

## Security notes

- Password protection starts **off**. Without a password, anyone who can reach the server can connect. Set one on shared or untrusted networks.
- The server listens on all network interfaces by default. Do not expose or port-forward its port to the public internet.
- The HTTPS certificate is self-signed, so it encrypts the connection but does not provide a certificate identity verified by a public certificate authority. Do not ignore warnings for an address you did not get from the app.
- Passwords set in the host page exist only for the current run. Closing and reopening the executable removes that password and its sessions.
- The command-line `-password` value may be visible in shell history or process details. Prefer setting it from the host page when possible.
- The app is designed for two trusted devices on a private network; it is not intended as a hardened public service.

