$ErrorActionPreference = 'Stop'
$id = [guid]::NewGuid().ToString('N').Substring(0,12)
$name = "ST$id"
$dir = Join-Path $env:ProgramData $name
$exe = Join-Path $dir 'reader.exe'
$pw = ConvertTo-SecureString ("Aa1!" + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    go test -mod=readonly -c -o $exe .
    if ($LASTEXITCODE) { throw 'Test build failed' }
    $account = New-LocalUser -Name $name -Password $pw
    $sid = $account.SID.Value
    if (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID.Value -eq $sid }) {
        throw 'Account is in Administrators'
    }
    icacls $dir /grant "*$($sid):(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot grant test read access' }
    $common = @('advfirewall','firewall','add','rule',"name=$name",'dir=in','action=allow',"program=$exe",'protocol=TCP','localport=28517')
    netsh @common remoteip=localsubnet profile=private,domain
    if ($LASTEXITCODE) { throw 'Local rule failed' }
    netsh @common localip=100.64.0.0/10 remoteip=100.64.0.0/10 profile=any
    if ($LASTEXITCODE) { throw 'Tailnet rule failed' }
    $argsList = @('-test.v','-test.run=^TestFirewallReader$','-test.timeout=30s')
    & $exe @argsList -reader=admin
    if ($LASTEXITCODE) { throw 'Administrator check failed' }
    $cred = [pscredential]::new("$env:COMPUTERNAME\$name", $pw)
    $p = Start-Process -FilePath $exe -ArgumentList ($argsList + "-reader=$sid") -Credential $cred -WorkingDirectory $dir -PassThru -Wait -RedirectStandardOutput "$dir\out.txt" -RedirectStandardError "$dir\err.txt"
    Get-Content "$dir\out.txt","$dir\err.txt"
    if ($p.ExitCode -ne 0 -or !(Select-String -Path "$dir\out.txt" -SimpleMatch '--- PASS: TestFirewallReader' -Quiet)) {
        throw "Standard user check failed ($($p.ExitCode))"
    }
} finally {
    netsh advfirewall firewall delete rule "name=$name" "program=$exe"
    $cleanup = $LASTEXITCODE
    if ($account) { Remove-LocalUser -SID $account.SID }
    Remove-Item $dir -Recurse -Force
    if ($cleanup) { throw 'Rule cleanup failed or no rules created' }
}
