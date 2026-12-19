# message-encrypt

Encrypt a file for the holder of an **RSA SSH key**, and decrypt it with the
corresponding private key. Other SSH key types, including Ed25519, are not
supported. Both scripts produce the same binary OpenSSL CMS format, using
RSA-OAEP with SHA-256 and authenticated AES-256-GCM encryption.
This detects modifications, but does not authenticate the sender: anyone
with the public key can create a message.

Requires OpenSSH (`ssh-keygen`) and OpenSSL 3 on the PATH. The Bash script
also requires Bash; the PowerShell script works with PowerShell on Windows or
Unix. No additional packages are needed.

```sh
bash message-encrypt.sh encrypt ~/.ssh/id_rsa.pub message.txt message.cms
bash message-encrypt.sh decrypt ~/.ssh/id_rsa message.cms decrypted.txt
```

```powershell
./message-encrypt.ps1 encrypt ~/.ssh/id_rsa.pub message.txt message.cms
./message-encrypt.ps1 decrypt ~/.ssh/id_rsa message.cms decrypted.txt
```

The private key is never modified. If it has a passphrase, `ssh-keygen` prompts
for it when decrypting. A temporary unencrypted copy is stored in a private
temporary directory and removed on normal exit; abnormal termination can leave
it behind. Use a trusted machine and secure temporary storage. Output files
are overwritten on success. A failed authentication does not replace the
output file. On Unix, decrypted output is restricted to the current user; on
Windows, protect the output location with appropriate permissions.
