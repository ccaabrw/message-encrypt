param(
    # The mandatory positional parameters make the command self-contained and
    # prevent accidental omission of the operation or either file path.
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('encrypt', 'decrypt')]
    [string] $Command,
    [Parameter(Mandatory = $true, Position = 1)]
    [string] $Key,
    [Parameter(Mandatory = $true, Position = 2)]
    [string] $InputFile,
    [Parameter(Mandatory = $true, Position = 3)]
    [string] $OutputFile
)

# Stop on native-command failures only after the script checks $LASTEXITCODE.
# This also prevents PowerShell from continuing after PowerShell-level errors.
$ErrorActionPreference = 'Stop'
$tempDir = $null
try {
    # Refuse an output path that is an existing directory.  Copy-Item could
    # otherwise produce surprising behavior, such as copying beneath it.
    if (Test-Path -LiteralPath $OutputFile -PathType Container) {
        throw 'Output must be a file, not a directory.'
    }

    # Windows and Unix need different temporary-directory ACL mechanisms.  Windows
    # receives an owner-only ACL; Unix uses mktemp plus explicit chmod operations.
    if ($env:OS -eq 'Windows_NT') {
        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())

        # Disable inherited ACL entries and grant only the current Windows SID
        # FullControl, including to files and directories created beneath this dir.
        $security = New-Object System.Security.AccessControl.DirectorySecurity
        $security.SetAccessRuleProtection($true, $false)
        $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $user, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $security.AddAccessRule($rule)
        if ($PSVersionTable.PSEdition -eq 'Core') {
            [System.IO.FileSystemAclExtensions]::CreateDirectory($security, $tempDir) | Out-Null
        } else {
            [System.IO.Directory]::CreateDirectory($tempDir, $security) | Out-Null
        }
    } else {
        # mktemp creates a unique directory and its mode is restricted to the owner.
        $tempDir = & mktemp -d
        if ($LASTEXITCODE -ne 0) { throw 'Could not create a temporary directory.' }
    }

    # Intermediate keys and plaintext are kept under $tempDir and only the final
    # result is copied to the caller-provided output path.
    $result = Join-Path $tempDir 'result'
    if ($Command -eq 'encrypt') {
        # CMS encryption supports RSA recipients; an SSH RSA key is recognizable
        # from the leading "ssh-rsa " text.  Other SSH key types are unsupported.
        if (-not (Select-String -LiteralPath $Key -Pattern '^ssh-rsa ' -Quiet)) {
            throw 'Encryption requires an RSA SSH public key.'
        }
        $public = Join-Path $tempDir 'public.pem'
        $signer = Join-Path $tempDir 'signer.pem'
        $cert = Join-Path $tempDir 'cert.pem'

        # Convert the SSH public key to PKCS#8 PEM for OpenSSL.  Array output is
        # normalized to text because WriteAllText expects a complete string.
        $pem = & ssh-keygen -e -m PKCS8 -f $Key
        if ($LASTEXITCODE -ne 0) { throw 'Could not convert the SSH public key.' }
        [System.IO.File]::WriteAllText($public, ($pem -join "`n") + "`n")

        # CMS requires an X.509 certificate.  Create a temporary ECDSA signing key
        # for a one-day certificate whose subject only identifies this utility.
        & openssl ecparam -name prime256v1 -genkey -noout -out $signer
        if ($LASTEXITCODE -ne 0) { throw 'Could not create the temporary certificate key.' }
        & openssl x509 -new -force_pubkey $public -key $signer -subj '/CN=message-encrypt' -days 1 -out $cert
        if ($LASTEXITCODE -ne 0) { throw 'Could not create the temporary certificate.' }

        # Encrypt in DER format with AES-256-GCM for confidentiality and integrity.
        # RSA-OAEP with SHA-256 protects the random CMS session key.
        & openssl cms -encrypt -binary -aes-256-gcm -outform DER -in $InputFile -out $result `
            -recip $cert -keyopt 'rsa_padding_mode:oaep' -keyopt 'rsa_oaep_md:sha256'
        if ($LASTEXITCODE -ne 0) { throw 'Encryption failed.' }
    } else {
        # Copy before conversion so the source private key is never changed.
        # This temporary copy can be passed safely to ssh-keygen for PEM conversion.
        $private = Join-Path $tempDir 'private'
        Copy-Item -LiteralPath $Key -Destination $private
        if ($env:OS -ne 'Windows_NT') {
            # Reduce Unix permissions before conversion even if the original key
            # had broader permissions or was copied from another location.
            & chmod 600 $private
            if ($LASTEXITCODE -ne 0) { throw 'Could not protect the temporary private key.' }
        }

        # PowerShell 7.3+ and newer argument passing do not need quotes around an
        # empty passphrase; older Windows PowerShell/Legacy mode does require "".
        $emptyPassphrase = if ($PSVersionTable.PSVersion -lt [version]'7.3' -or
            $PSNativeCommandArgumentPassing -eq 'Legacy') { '""' } else { '' }

        # ssh-keygen converts the copied OpenSSH key to PEM.  It prompts for the
        # source passphrase while -N '' leaves the temporary converted copy unencrypted.
        & ssh-keygen -q -p -m PEM -N $emptyPassphrase -f $private | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'Could not convert the SSH private key.' }

        # CMS decryption verifies integrity and recovers plaintext to the temporary
        # result.  A wrong key or modified ciphertext fails rather than publishing
        # partial or unauthentic output.
        & openssl cms -decrypt -binary -inform DER -in $InputFile -out $result -inkey $private
        if ($LASTEXITCODE -ne 0) { throw 'Decryption or authentication failed.' }
        if ($env:OS -ne 'Windows_NT') {
            # Use owner-only permissions for plaintext and for an existing output
            # path; umask-like behavior for Windows should be handled by ACLs elsewhere.
            & chmod 600 $result
            if ($LASTEXITCODE -ne 0) { throw 'Could not protect the decrypted result.' }
            if (Test-Path -LiteralPath $OutputFile) {
                & chmod 600 $OutputFile
                if ($LASTEXITCODE -ne 0) { throw 'Could not protect the output file.' }
            }
        }
    }
    # Copy only after encryption or authenticated decryption succeeds.  Existing
    # output is replaced with -Force, preserving the script's documented behavior.
    Copy-Item -LiteralPath $result -Destination $OutputFile -Force
} finally {
    # Remove private key material, certificates, and plaintext even after an
    # handled or unhandled error.  Test-Path avoids cleanup attempts for absent dirs.
    if ($tempDir -and (Test-Path -LiteralPath $tempDir)) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force
    }
}
