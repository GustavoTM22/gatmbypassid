param([string]$WdkPath = "C:\Program Files (x86)\Windows Kits\10")
$cert = New-SelfSignedCertificate -DnsName "localhost" -CertStoreLocation "Cert:\CurrentUser\My" -NotAfter (Get-Date).AddYears(5)
$certdir = Join-Path $env:TEMP "gbi_spoof.cer"
$null = Start-Process -FilePath "signtool.exe" -ArgumentList "sign /v /fd SHA256 /sha256 /tr http://timestamp.digicert.com /td SHA256 /f `"$certdir`"" -Verb RunAs -Wait -WindowStyle Hidden
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store("Root","LocalMachine")
$store.Open("Write")
$store.Add($cert) | Out-Null
$store.Close()
bcdedit /set testsigning on
sc.exe create gbi type= kernel binPath= "C:\gbi\out\gbi_spoof.sys" start= demand
sc.exe description gbi displayName= "GBI spoof" state= 7
