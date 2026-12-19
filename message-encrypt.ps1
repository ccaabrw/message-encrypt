param(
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

$ErrorActionPreference = 'Stop'
$tempDir = $null
try {
    if (Test-Path -LiteralPath $OutputFile -PathType Container) {
        throw 'Output must be a file, not a directory.'
    }
    if ($env:OS -eq 'Windows_NT') {
        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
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
        $tempDir = & mktemp -d
        if ($LASTEXITCODE -ne 0) { throw 'Could not create a temporary directory.' }
    }

    $result = Join-Path $tempDir 'result'
    if ($Command -eq 'encrypt') {
        if (-not (Select-String -LiteralPath $Key -Pattern '^ssh-rsa ' -Quiet)) {
            throw 'Encryption requires an RSA SSH public key.'
        }
        $public = Join-Path $tempDir 'public.pem'
        $signer = Join-Path $tempDir 'signer.pem'
        $cert = Join-Path $tempDir 'cert.pem'
        $pem = & ssh-keygen -e -m PKCS8 -f $Key
        if ($LASTEXITCODE -ne 0) { throw 'Could not convert the SSH public key.' }
        [System.IO.File]::WriteAllText($public, ($pem -join "`n") + "`n")
        & openssl ecparam -name prime256v1 -genkey -noout -out $signer
        if ($LASTEXITCODE -ne 0) { throw 'Could not create the temporary certificate key.' }
        & openssl x509 -new -force_pubkey $public -key $signer -subj '/CN=message-encrypt' -days 1 -out $cert
        if ($LASTEXITCODE -ne 0) { throw 'Could not create the temporary certificate.' }
        & openssl cms -encrypt -binary -aes-256-gcm -outform DER -in $InputFile -out $result `
            -recip $cert -keyopt 'rsa_padding_mode:oaep' -keyopt 'rsa_oaep_md:sha256'
        if ($LASTEXITCODE -ne 0) { throw 'Encryption failed.' }
    } else {
        $private = Join-Path $tempDir 'private'
        Copy-Item -LiteralPath $Key -Destination $private
        if ($env:OS -ne 'Windows_NT') {
            & chmod 600 $private
            if ($LASTEXITCODE -ne 0) { throw 'Could not protect the temporary private key.' }
        }
        $emptyPassphrase = if ($PSVersionTable.PSVersion -lt [version]'7.3' -or
            $PSNativeCommandArgumentPassing -eq 'Legacy') { '""' } else { '' }
        & ssh-keygen -q -p -m PEM -N $emptyPassphrase -f $private | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'Could not convert the SSH private key.' }
        & openssl cms -decrypt -binary -inform DER -in $InputFile -out $result -inkey $private
        if ($LASTEXITCODE -ne 0) { throw 'Decryption or authentication failed.' }
        if ($env:OS -ne 'Windows_NT') {
            & chmod 600 $result
            if ($LASTEXITCODE -ne 0) { throw 'Could not protect the decrypted result.' }
            if (Test-Path -LiteralPath $OutputFile) {
                & chmod 600 $OutputFile
                if ($LASTEXITCODE -ne 0) { throw 'Could not protect the output file.' }
            }
        }
    }
    Copy-Item -LiteralPath $result -Destination $OutputFile -Force
} finally {
    if ($tempDir -and (Test-Path -LiteralPath $tempDir)) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force
    }
}
