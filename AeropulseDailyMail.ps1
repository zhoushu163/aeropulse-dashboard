[CmdletBinding()]
param(
    [string]$ConfigPath,
    [string]$SampleDataPath,
    [switch]$UseLiveReference,
    [switch]$PreviewOnly,
    [switch]$Send,
    [string]$HistoryPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:AeroIv = '1954682168745975'

function ConvertTo-AeroHex {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    return -join ($Bytes | ForEach-Object { $_.ToString('x2') })
}

function New-AeroAesKey {
    $bytes = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return ConvertTo-AeroHex -Bytes $bytes
}

function Protect-AeroAesText {
    param(
        [Parameter(Mandatory)][string]$Text,
        [Parameter(Mandatory)][string]$Key,
        [string]$InitializationVector = $script:AeroIv
    )
    $keyBytes = [Text.Encoding]::UTF8.GetBytes($Key)
    $ivBytes = [Text.Encoding]::UTF8.GetBytes($InitializationVector)
    if ($keyBytes.Length -notin @(16, 24, 32)) { throw 'AES 密钥长度无效。' }
    if ($ivBytes.Length -ne 16) { throw 'AeroPulse AES IV 必须为 16 字节。' }
    $aes = [Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $keyBytes
        $aes.IV = $ivBytes
        $plain = [Text.Encoding]::UTF8.GetBytes($Text)
        $encryptor = $aes.CreateEncryptor()
        try { $cipher = $encryptor.TransformFinalBlock($plain, 0, $plain.Length) } finally { $encryptor.Dispose() }
        return [Convert]::ToBase64String($cipher)
    } finally { $aes.Dispose() }
}

function Unprotect-AeroAesText {
    param(
        [Parameter(Mandatory)][string]$Text,
        [Parameter(Mandatory)][string]$Key,
        [string]$InitializationVector = $script:AeroIv
    )
    $aes = [Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = [Text.Encoding]::UTF8.GetBytes($Key)
        $aes.IV = [Text.Encoding]::UTF8.GetBytes($InitializationVector)
        $cipher = [Convert]::FromBase64String($Text)
        $decryptor = $aes.CreateDecryptor()
        try { $plain = $decryptor.TransformFinalBlock($cipher, 0, $cipher.Length) } finally { $decryptor.Dispose() }
        return [Text.Encoding]::UTF8.GetString($plain)
    } finally { $aes.Dispose() }
}

function Read-DerLength {
    param([byte[]]$Bytes, [ref]$Offset)
    if ($Offset.Value -ge $Bytes.Length) { throw 'RSA 公钥 DER 长度字段不完整。' }
    $first = [int]$Bytes[$Offset.Value]
    $Offset.Value++
    if (($first -band 0x80) -eq 0) { return $first }
    $count = $first -band 0x7f
    if ($count -lt 1 -or $count -gt 4 -or ($Offset.Value + $count) -gt $Bytes.Length) {
        throw 'RSA 公钥 DER 长度字段无效。'
    }
    $length = 0
    for ($i = 0; $i -lt $count; $i++) {
        $length = ($length -shl 8) -bor [int]$Bytes[$Offset.Value]
        $Offset.Value++
    }
    return $length
}

function Read-DerElement {
    param([byte[]]$Bytes, [ref]$Offset, [byte]$ExpectedTag)
    if ($Offset.Value -ge $Bytes.Length) { throw 'RSA 公钥 DER 元素不完整。' }
    $tag = $Bytes[$Offset.Value]
    $Offset.Value++
    if ($tag -ne $ExpectedTag) { throw ('RSA 公钥 DER 标签无效：0x{0:X2}。' -f $tag) }
    $length = Read-DerLength -Bytes $Bytes -Offset $Offset
    if ($length -lt 0 -or ($Offset.Value + $length) -gt $Bytes.Length) { throw 'RSA 公钥 DER 内容长度无效。' }
    $content = New-Object byte[] $length
    [Array]::Copy($Bytes, $Offset.Value, $content, 0, $length)
    $Offset.Value += $length
    return ,$content
}

function Remove-DerIntegerPadding {
    param([byte[]]$Bytes)
    $start = 0
    while ($start -lt ($Bytes.Length - 1) -and $Bytes[$start] -eq 0) { $start++ }
    $result = New-Object byte[] ($Bytes.Length - $start)
    [Array]::Copy($Bytes, $start, $result, 0, $result.Length)
    return ,$result
}

function Get-RsaPublicKeyParameters {
    param([Parameter(Mandatory)][string]$PublicKeyText)
    $isPkcs1 = $PublicKeyText -match 'BEGIN RSA PUBLIC KEY'
    $base64 = $PublicKeyText `
        -replace '-----BEGIN (RSA )?PUBLIC KEY-----', '' `
        -replace '-----END (RSA )?PUBLIC KEY-----', '' `
        -replace '\s', ''
    try { $der = [Convert]::FromBase64String($base64) } catch { throw 'AeroPulse RSA 公钥不是有效的 Base64/PEM。' }

    $offset = 0
    $outer = [byte[]](Read-DerElement -Bytes $der -Offset ([ref]$offset) -ExpectedTag 0x30)
    if ($isPkcs1) {
        $rsaContent = $outer
    } else {
        $spkiOffset = 0
        [void](Read-DerElement -Bytes $outer -Offset ([ref]$spkiOffset) -ExpectedTag 0x30)
        $bitString = [byte[]](Read-DerElement -Bytes $outer -Offset ([ref]$spkiOffset) -ExpectedTag 0x03)
        if ($bitString.Length -lt 2 -or $bitString[0] -ne 0) { throw 'AeroPulse RSA 公钥 BIT STRING 无效。' }
        $rsaDer = New-Object byte[] ($bitString.Length - 1)
        [Array]::Copy($bitString, 1, $rsaDer, 0, $rsaDer.Length)
        $rsaOffset = 0
        $rsaContent = [byte[]](Read-DerElement -Bytes $rsaDer -Offset ([ref]$rsaOffset) -ExpectedTag 0x30)
    }

    $contentOffset = 0
    $modulus = [byte[]](Read-DerElement -Bytes $rsaContent -Offset ([ref]$contentOffset) -ExpectedTag 0x02)
    $exponent = [byte[]](Read-DerElement -Bytes $rsaContent -Offset ([ref]$contentOffset) -ExpectedTag 0x02)
    $parameters = New-Object Security.Cryptography.RSAParameters
    $parameters.Modulus = Remove-DerIntegerPadding -Bytes $modulus
    $parameters.Exponent = Remove-DerIntegerPadding -Bytes $exponent
    return $parameters
}

function Protect-AeroRsaText {
    param(
        [Parameter(Mandatory)][string]$Text,
        [Parameter(Mandatory)][string]$PublicKeyText
    )
    $parameters = Get-RsaPublicKeyParameters -PublicKeyText $PublicKeyText
    $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider
    try {
        $rsa.PersistKeyInCsp = $false
        $rsa.ImportParameters($parameters)
        $encrypted = $rsa.Encrypt([Text.Encoding]::UTF8.GetBytes($Text), $false)
        return [Convert]::ToBase64String($encrypted)
    } finally { $rsa.Dispose() }
}

function ConvertTo-AbsoluteProjectPath {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ProjectRoot)
    $expanded = [Environment]::ExpandEnvironmentVariables($Path)
    if ([IO.Path]::IsPathRooted($expanded)) { return $expanded }
    return [IO.Path]::GetFullPath((Join-Path $ProjectRoot $expanded))
}

function Get-AeroCredential {
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)][string]$ProjectRoot)
    if ($env:AEROPULSE_APP_ID -and $env:AEROPULSE_APP_SECRET) {
        return [pscustomobject]@{ AppId = $env:AEROPULSE_APP_ID; AppSecret = $env:AEROPULSE_APP_SECRET }
    }
    $secretPath = ConvertTo-AbsoluteProjectPath -Path ([string]$Config.SecretPath) -ProjectRoot $ProjectRoot
    if (-not (Test-Path -LiteralPath $secretPath)) {
        throw "缺少本机加密凭据文件。请先运行 scripts\Setup-AeropulseSecrets.ps1。"
    }
    $credential = Import-Clixml -LiteralPath $secretPath
    return [pscustomobject]@{
        AppId = $credential.UserName
        AppSecret = $credential.GetNetworkCredential().Password
    }
}

function Invoke-AeroApiRequest {
    param(
        [Parameter(Mandatory)][string]$BaseUrl,
        [Parameter(Mandatory)][string]$Endpoint,
        [Parameter(Mandatory)]$BusinessData,
        [Parameter(Mandatory)][string]$PublicKeyText,
        [string]$AppId,
        [string]$AccessToken
    )
    $aesKey = New-AeroAesKey
    $plainJson = $BusinessData | ConvertTo-Json -Compress -Depth 8
    $payload = [ordered]@{
        data = Protect-AeroAesText -Text $plainJson -Key $aesKey
        key = Protect-AeroRsaText -Text $aesKey -PublicKeyText $PublicKeyText
    }
    $headers = @{}
    if ($AppId) { $headers.appId = $AppId }
    if ($AccessToken) { $headers.'Api-Content-Auth' = $AccessToken }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    try {
        $response = Invoke-RestMethod -Method Post -Uri ($BaseUrl.TrimEnd('/') + '/' + $Endpoint.TrimStart('/')) `
            -Headers $headers -ContentType 'application/json; charset=utf-8' `
            -Body ($payload | ConvertTo-Json -Compress) -TimeoutSec 30
    } catch {
        throw "AeroPulse API 请求失败（$Endpoint）：$($_.Exception.Message)"
    }
    if (-not $response.success -or [int]$response.code -ne 200) {
        $message = if ($response.message) { [string]$response.message } else { '未知错误' }
        throw "AeroPulse API 返回失败（$Endpoint）：$message"
    }
    return [pscustomobject]@{ Response = $response; AesKey = $aesKey }
}

function Get-AeroAccessToken {
    param($Config, [string]$PublicKeyText, $Credential)
    $timestamp = [long](([DateTime]::UtcNow - [DateTime]'1970-01-01').TotalMilliseconds)
    $request = Invoke-AeroApiRequest -BaseUrl $Config.ApiBaseUrl -Endpoint 'auth' `
        -BusinessData ([ordered]@{ appSecret = $Credential.AppSecret; timestamp = $timestamp }) `
        -PublicKeyText $PublicKeyText -AppId $Credential.AppId
    $item = @($request.Response.data)[0]
    if (-not $item.accessToken) { throw 'AeroPulse 认证响应缺少 accessToken。' }
    return [string]$item.accessToken
}

function Normalize-DeviceUuid {
    param([AllowNull()][string]$Value)
    if (-not $Value) { return '' }
    return ($Value -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
}

function Get-AeroDevice {
    param($Config, [string]$PublicKeyText, [string]$AccessToken)
    if ($Config.DeviceId -and [string]$Config.DeviceId -notin @('', '0')) {
        return [pscustomobject]@{
            DeviceId = [string]$Config.DeviceId
            DeviceName = [string]$Config.DeviceName
            DeviceMac = [string]$Config.DeviceUuid
            DeviceStatus = -1
            Location = [string]$Config.Location
        }
    }
    $request = Invoke-AeroApiRequest -BaseUrl $Config.ApiBaseUrl -Endpoint 'deviceList' `
        -BusinessData ([ordered]@{ pageNo = 1; pageSize = 99 }) `
        -PublicKeyText $PublicKeyText -AccessToken $AccessToken
    $devices = foreach ($item in @($request.Response.data)) {
        $deviceId = Unprotect-AeroAesText -Text ([string]$item.deviceId) -Key $request.AesKey
        $deviceMac = Unprotect-AeroAesText -Text ([string]$item.deviceMac) -Key $request.AesKey
        [pscustomobject]@{
            DeviceId = $deviceId
            DeviceName = [string]$item.deviceName
            DeviceMac = $deviceMac
            DeviceStatus = [int]$item.deviceStatus
            Location = [string]$item.location
        }
    }
    $wantedUuid = Normalize-DeviceUuid -Value ([string]$Config.DeviceUuid)
    $matches = @()
    if ($wantedUuid) {
        $matches = @($devices | Where-Object { (Normalize-DeviceUuid -Value $_.DeviceMac) -eq $wantedUuid })
    }
    if ($matches.Count -eq 0 -and $Config.DeviceName) {
        $matches = @($devices | Where-Object { $_.DeviceName -eq [string]$Config.DeviceName })
    }
    if ($matches.Count -ne 1) {
        throw "无法唯一匹配 AeroPulse 设备；UUID/名称匹配到 $($matches.Count) 台设备。"
    }
    return $matches[0]
}

function Get-AeroConfiguredDevices {
    param($Config, [string]$PublicKeyText, [string]$AccessToken)
    $request = Invoke-AeroApiRequest -BaseUrl $Config.ApiBaseUrl -Endpoint 'deviceList' `
        -BusinessData ([ordered]@{ pageNo = 1; pageSize = 99 }) `
        -PublicKeyText $PublicKeyText -AccessToken $AccessToken
    $available = foreach ($item in @($request.Response.data)) {
        [pscustomobject]@{
            DeviceId = Unprotect-AeroAesText -Text ([string]$item.deviceId) -Key $request.AesKey
            DeviceName = [string]$item.deviceName
            DeviceMac = Unprotect-AeroAesText -Text ([string]$item.deviceMac) -Key $request.AesKey
            DeviceStatus = [int]$item.deviceStatus
            Location = [string]$item.location
        }
    }
    $selected = foreach ($wanted in @($Config.Devices)) {
        $wantedUuid = Normalize-DeviceUuid -Value ([string]$wanted.Uuid)
        $matches = @($available | Where-Object { (Normalize-DeviceUuid -Value $_.DeviceMac) -eq $wantedUuid })
        if ($matches.Count -eq 0) { $matches = @($available | Where-Object { $_.DeviceName -eq [string]$wanted.Name }) }
        if ($matches.Count -ne 1) { throw "无法唯一匹配设备 $($wanted.Name)；匹配到 $($matches.Count) 台。" }
        $matched = $matches[0]
        [pscustomobject]@{
            DeviceId = $matched.DeviceId
            DeviceName = $matched.DeviceName
            DeviceMac = $matched.DeviceMac
            DeviceStatus = $matched.DeviceStatus
            Location = if ($wanted.Location) { [string]$wanted.Location } else { $matched.Location }
            Group = [string]$wanted.Group
        }
    }
    if (@($selected).Count -ne @($Config.Devices).Count) { throw 'AeroPulse 配置设备数量与匹配结果不一致。' }
    return @($selected)
}

function Get-AeroLatestData {
    param($Config, [string]$PublicKeyText, [string]$AccessToken, $Device)
    $request = Invoke-AeroApiRequest -BaseUrl $Config.ApiBaseUrl -Endpoint 'deviceLatestData' `
        -BusinessData ([ordered]@{ deviceId = [string]$Device.DeviceId }) `
        -PublicKeyText $PublicKeyText -AccessToken $AccessToken
    $items = @($request.Response.data)
    if ($items.Count -ne 1) { throw "AeroPulse 最新数据接口返回 $($items.Count) 条记录。" }
    return $items[0]
}

function Format-AeroValue {
    param($Value, [string]$Unit = '', [int]$Digits = 1, [switch]$AllowNegative)
    if ($null -eq $Value) { return '无数据' }
    $number = 0.0
    if (-not [double]::TryParse([string]$Value, [ref]$number)) { return '无数据' }
    if (-not $AllowNegative -and $number -lt 0) { return '无数据' }
    $formatted = $number.ToString("F$Digits", [Globalization.CultureInfo]::InvariantCulture)
    if ($Unit) { return "$formatted $Unit" }
    return $formatted
}

function ConvertFrom-AeroUnixMilliseconds {
    param($Value, [string]$TimeZoneId = 'China Standard Time')
    if ($null -eq $Value) { return '时间未知' }
    $milliseconds = 0L
    if (-not [long]::TryParse([string]$Value, [ref]$milliseconds) -or $milliseconds -le 0) { return '时间未知' }
    $utc = [DateTime]::SpecifyKind(([DateTime]'1970-01-01').AddMilliseconds($milliseconds), [DateTimeKind]::Utc)
    try { $local = [TimeZoneInfo]::ConvertTimeBySystemTimeZoneId($utc, $TimeZoneId) } catch { $local = $utc.ToLocalTime() }
    return $local.ToString('yyyy-MM-dd HH:mm:ss')
}

function ConvertFrom-AeroUnixMillisecondsLabel {
    param($Value, [string]$TimeZoneId = 'China Standard Time')
    if ($null -eq $Value) { return '时间未知' }
    $milliseconds = 0L
    if (-not [long]::TryParse([string]$Value, [ref]$milliseconds) -or $milliseconds -le 0) { return '时间未知' }
    $utc = [DateTime]::SpecifyKind(([DateTime]'1970-01-01').AddMilliseconds($milliseconds), [DateTimeKind]::Utc)
    try { $local = [TimeZoneInfo]::ConvertTimeBySystemTimeZoneId($utc, $TimeZoneId) } catch { $local = $utc.ToLocalTime() }
    return $local.ToString('yyyy.M.d HH:mm')
}

function Get-WeatherDescription {
    param($Code)
    $value = 0
    if (-not [int]::TryParse([string]$Code, [ref]$value)) { return '天气未知' }
    if ($value -eq 0) { return '晴' }
    if ($value -in @(1, 2)) { return '少云' }
    if ($value -eq 3) { return '阴' }
    if ($value -in @(45, 48)) { return '雾' }
    if ($value -in @(51, 53, 55, 56, 57)) { return '毛毛雨' }
    if ($value -in @(61, 63, 65, 66, 67, 80, 81, 82)) { return '雨' }
    if ($value -in @(71, 73, 75, 77, 85, 86)) { return '雪' }
    if ($value -in @(95, 96, 99)) { return '雷雨' }
    return '天气代码 ' + $value
}

function Invoke-PublicJsonGet {
    param([Parameter(Mandatory)][string]$Uri)
    try {
        return Invoke-RestMethod -Method Get -Uri $Uri -TimeoutSec 20
    } catch {
        $nativeError = $_.Exception.Message
    }

    $candidates = @()
    $command = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($command) { $candidates += $command.Source }
    $codexPython = Join-Path $env:USERPROFILE '.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'
    if (Test-Path -LiteralPath $codexPython) { $candidates += $codexPython }
    $pythonCode = 'import json,sys,urllib.request; print(json.dumps(json.load(urllib.request.urlopen(sys.argv[1], timeout=20))))'
    foreach ($python in ($candidates | Select-Object -Unique)) {
        try {
            $json = & $python -c $pythonCode $Uri 2>$null
            if ($LASTEXITCODE -eq 0 -and $json) { return ($json | ConvertFrom-Json) }
        } catch { }
    }
    throw "公共网络数据请求失败：$nativeError"
}

function New-UnavailableReferenceData {
    param([string]$Name, [string]$Message)
    return [pscustomobject]@{
        Available = $false
        Name = $Name
        Message = $Message
        DataTime = '时间未知'
        AirDataTime = '时间未知'
        Temperature = $null
        Humidity = $null
        ApparentTemperature = $null
        Precipitation = $null
        WeatherCode = $null
        WeatherDescription = '暂不可用'
        WindSpeed = $null
        UsAqi = $null
        Pm25 = $null
        Pm10 = $null
    }
}

function Get-WestTaihuReferenceData {
    param($Config)
    $reference = $Config.Reference
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $latitude = ([double]$reference.Latitude).ToString($culture)
    $longitude = ([double]$reference.Longitude).ToString($culture)
    $timezone = [Uri]::EscapeDataString([string]$reference.ApiTimeZone)
    $weatherUrl = "https://api.open-meteo.com/v1/forecast?latitude=$latitude&longitude=$longitude&current=temperature_2m,relative_humidity_2m,apparent_temperature,precipitation,weather_code,wind_speed_10m&timezone=$timezone"
    $airUrl = "https://air-quality-api.open-meteo.com/v1/air-quality?latitude=$latitude&longitude=$longitude&current=us_aqi,pm2_5,pm10&timezone=$timezone"
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $weather = Invoke-PublicJsonGet -Uri $weatherUrl
        $air = Invoke-PublicJsonGet -Uri $airUrl
    } catch {
        throw "常州西太湖室外参照数据获取失败：$($_.Exception.Message)"
    }
    return [pscustomobject]@{
        Available = $true
        Name = [string]$reference.Name
        Message = ''
        DataTime = [string]$weather.current.time
        AirDataTime = [string]$air.current.time
        Temperature = $weather.current.temperature_2m
        Humidity = $weather.current.relative_humidity_2m
        ApparentTemperature = $weather.current.apparent_temperature
        Precipitation = $weather.current.precipitation
        WeatherCode = $weather.current.weather_code
        WeatherDescription = Get-WeatherDescription -Code $weather.current.weather_code
        WindSpeed = $weather.current.wind_speed_10m
        UsAqi = $air.current.us_aqi
        Pm25 = $air.current.pm2_5
        Pm10 = $air.current.pm10
    }
}

function Get-AeroNumber {
    param($Value, [switch]$AllowNegative)
    if ($null -eq $Value) { return $null }
    $number = 0.0
    if (-not [double]::TryParse([string]$Value, [ref]$number)) { return $null }
    if (-not $AllowNegative -and $number -lt 0) { return $null }
    return $number
}

function Format-ComparisonDelta {
    param($Indoor, $Outdoor, [string]$Unit, [int]$Digits = 1)
    $insideValue = Get-AeroNumber -Value $Indoor
    $outsideValue = Get-AeroNumber -Value $Outdoor
    if ($null -eq $insideValue -or $null -eq $outsideValue) { return '无法比较' }
    $delta = $insideValue - $outsideValue
    $sign = if ($delta -gt 0) { '+' } else { '' }
    return "室内 $sign$($delta.ToString("F$Digits", [Globalization.CultureInfo]::InvariantCulture)) $Unit"
}

function New-AeroHtmlReport {
    param($Config, $Device, $Data, $ReferenceData, [switch]$IsSample)
    $encode = { param($s) [Net.WebUtility]::HtmlEncode([string]$s) }
    $deviceName = & $encode $Device.DeviceName
    $location = & $encode $Config.Location
    $status = if ([int]$Device.DeviceStatus -eq 1) { '在线' } elseif ([int]$Device.DeviceStatus -eq 0) { '离线' } else { '状态未知' }
    $dataTime = ConvertFrom-AeroUnixMilliseconds -Value $Data.dataTime -TimeZoneId $Config.TimeZoneId
    $aqi = Format-AeroValue -Value $Data.airQuality -Digits 1
    $metrics = @(
        @('PM2.5', (Format-AeroValue $Data.pm25 'µg/m³' 1)),
        @('PM10', (Format-AeroValue $Data.pm10 'µg/m³' 1)),
        @('CO₂', (Format-AeroValue $Data.co2 'ppm' 0)),
        @('TVOC', (Format-AeroValue $Data.tvocPpb 'ppb' 0)),
        @('温度', (Format-AeroValue $Data.temperature '°C' 1)),
        @('湿度', (Format-AeroValue $Data.humidity '%' 1)),
        @('气压', (Format-AeroValue $Data.pressure 'hPa' 1)),
        @('噪声', (Format-AeroValue $Data.noise 'dB' 1)),
        @('信号 RSSI', (Format-AeroValue -Value $Data.rssi -Unit 'dBm' -Digits 0 -AllowNegative))
    )
    $cards = foreach ($metric in $metrics) {
        "<td style='width:33.33%;padding:6px'><div style='border:1px solid #dbe4ee;border-radius:10px;padding:12px;background:#f8fafc'><div style='font-size:12px;color:#64748b'>$(& $encode $metric[0])</div><div style='font-size:20px;font-weight:700;margin-top:4px'>$(& $encode $metric[1])</div></div></td>"
    }
    $rows = for ($i = 0; $i -lt $cards.Count; $i += 3) {
        $last = [Math]::Min($i + 2, $cards.Count - 1)
        '<tr>' + ($cards[$i..$last] -join '') + '</tr>'
    }
    $generated = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $sampleLabel = if ($IsSample) { ' · 室内示例数据' } else { '' }
    if ($ReferenceData.Available) {
        $referenceName = & $encode $ReferenceData.Name
        $referenceTime = & $encode ([string]$ReferenceData.DataTime).Replace('T', ' ')
        $referenceWeather = & $encode $ReferenceData.WeatherDescription
        $referenceBlock = @"
<tr><td style="padding:4px 28px 20px"><div style="background:#eef7f4;border-left:4px solid #16856b;border-radius:8px;padding:14px 16px;font-size:13px;line-height:1.8;color:#24433d"><strong>室外参照：$referenceName</strong>（$referenceTime，$referenceWeather）<br>温度 $(Format-AeroValue $ReferenceData.Temperature '°C' 1) · 湿度 $(Format-AeroValue $ReferenceData.Humidity '%' 0) · PM2.5 $(Format-AeroValue $ReferenceData.Pm25 'µg/m³' 1) · PM10 $(Format-AeroValue $ReferenceData.Pm10 'µg/m³' 1) · US AQI $(Format-AeroValue $ReferenceData.UsAqi '' 0)</div></td></tr>
"@
    } else {
        $referenceBlock = '<tr><td style="padding:4px 28px 20px"><div style="background:#f8fafc;border-left:4px solid #94a3b8;border-radius:8px;padding:14px 16px;font-size:13px;color:#475569">常州西太湖室外网络参照暂不可用，本次邮件仅展示室内设备数据。</div></td></tr>'
    }
    $document = @"
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>$deviceName 空气质量日报</title></head>
<body style="margin:0;background:#eef2f7;font-family:'Segoe UI','Microsoft YaHei',Arial,sans-serif;color:#0f172a">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="padding:24px 12px"><tr><td align="center">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:650px;background:#fff;border-radius:16px;overflow:hidden">
<tr><td style="background:#0f3b68;color:#fff;padding:24px 28px"><div style="font-size:13px;color:#c9def2">AeroPulse 设备空气质量日报$sampleLabel</div><div style="font-size:24px;font-weight:700;margin-top:6px">$deviceName</div><div style="font-size:13px;color:#c9def2;margin-top:6px">$location · $status · 数据时间 $dataTime</div></td></tr>
<tr><td style="padding:24px 28px 10px"><div style="font-size:13px;color:#64748b">设备 AQI</div><div style="font-size:48px;font-weight:800;color:#0f3b68;line-height:1.1">$aqi</div></td></tr>
<tr><td style="padding:4px 22px 18px"><table role="presentation" width="100%" cellspacing="0" cellpadding="0">$($rows -join '')</table></td></tr>
$referenceBlock
<tr><td style="border-top:1px solid #e2e8f0;padding:16px 28px 22px;font-size:11px;line-height:1.6;color:#64748b">室内数据来自 AeroPulse 设备 API；室外参照来自 Open-Meteo 天气模型与 CAMS 空气质量模型，不是常州官方监测站实测。AeroPulse API 未说明 airQuality 的具体 AQI 标准，因此设备 AQI 与室外 US AQI 分别展示，不直接比较。接口返回 -1 的传感器字段显示为“无数据”。<br>生成时间：$generated</td></tr>
</table></td></tr></table></body></html>
"@
    return $document
}

function New-AeroDashboard {
    param($Config, $Device, $Data, $ReferenceData, [switch]$IsSample)
    $encode = { param($s) [Net.WebUtility]::HtmlEncode([string]$s) }
    $deviceName = & $encode $Device.DeviceName
    $location = & $encode $Config.Location
    $deviceTime = ConvertFrom-AeroUnixMilliseconds -Value $Data.dataTime -TimeZoneId $Config.TimeZoneId
    $deviceStatus = if ([int]$Device.DeviceStatus -eq 1) { '在线' } elseif ([int]$Device.DeviceStatus -eq 0) { '离线' } else { '状态未知' }
    $comparisons = @(
        [pscustomobject]@{ Label='温度'; Indoor=$Data.temperature; Outdoor=$ReferenceData.Temperature; Unit='°C'; Digits=1 },
        [pscustomobject]@{ Label='湿度'; Indoor=$Data.humidity; Outdoor=$ReferenceData.Humidity; Unit='%'; Digits=0 },
        [pscustomobject]@{ Label='PM2.5'; Indoor=$Data.pm25; Outdoor=$ReferenceData.Pm25; Unit='µg/m³'; Digits=1 },
        [pscustomobject]@{ Label='PM10'; Indoor=$Data.pm10; Outdoor=$ReferenceData.Pm10; Unit='µg/m³'; Digits=1 }
    )
    $comparisonCards = foreach ($item in $comparisons) {
        $inside = Format-AeroValue -Value $item.Indoor -Unit $item.Unit -Digits $item.Digits
        $outside = Format-AeroValue -Value $item.Outdoor -Unit $item.Unit -Digits $item.Digits
        $delta = Format-ComparisonDelta -Indoor $item.Indoor -Outdoor $item.Outdoor -Unit $item.Unit -Digits $item.Digits
        @"
<article class="compare-card"><h3>$($item.Label)</h3><div class="pair"><div><span>室内设备</span><strong>$inside</strong></div><div><span>西太湖室外</span><strong>$outside</strong></div></div><p>$delta</p></article>
"@
    }
    $referenceStatus = if ($ReferenceData.Available) {
        "$(Format-AeroValue $ReferenceData.Temperature '°C' 1) · $(Format-AeroValue $ReferenceData.Humidity '%' 0) · $(& $encode $ReferenceData.WeatherDescription)"
    } else { '网络参照暂不可用' }
    $referenceTime = if ($ReferenceData.Available) { "天气 $(([string]$ReferenceData.DataTime).Replace('T',' ')) · 空气 $(([string]$ReferenceData.AirDataTime).Replace('T',' '))" } else { '时间未知' }
    $indoorEyebrow = if ($IsSample) { '室内 AeroPulse · 示例数据' } else { "室内 AeroPulse · $deviceStatus" }
    $sampleNote = if ($IsSample) { '当前室内数值来自厂商示例，仅用于展示布局；取得 AeroPulse API 凭据后会自动替换为设备实时值。' } else { '' }
    $generated = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    return @"
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AeroPulse 室内外空气质量看板</title>
<style>
:root{color-scheme:light;font-family:"Segoe UI","Microsoft YaHei",Arial,sans-serif;background:#eef3f7;color:#13263a}*{box-sizing:border-box}body{margin:0;background:linear-gradient(135deg,#eef3f7,#e4eef2);padding:28px}.dashboard{max-width:1080px;margin:auto}.top{display:flex;justify-content:space-between;gap:24px;align-items:flex-end;margin-bottom:18px}.top h1{margin:0 0 6px;font-size:28px}.top p{margin:0;color:#607385}.source-time{text-align:right;font-size:13px;color:#607385}.summary,.comparison{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;margin-bottom:16px}.summary-card,.compare-card,.weather-strip{background:#fff;border:1px solid #d9e4ec;border-radius:16px;box-shadow:0 10px 26px rgba(25,53,74,.07)}.summary-card{padding:22px}.eyebrow{font-size:12px;color:#647b8c;text-transform:uppercase;letter-spacing:.08em}.summary-card h2{margin:7px 0 3px;font-size:20px}.aqi{font-size:46px;font-weight:750;color:#124e78;margin:16px 0 4px}.aqi-label{color:#607385}.compare-card{padding:18px}.compare-card h3{margin:0 0 14px;font-size:16px}.pair{display:grid;grid-template-columns:1fr 1fr;gap:12px}.pair div{padding:12px;background:#f4f8fa;border-radius:10px}.pair span{display:block;font-size:12px;color:#667d8e}.pair strong{display:block;margin-top:5px;font-size:20px}.compare-card p{margin:12px 0 0;color:#356b5f;font-weight:600}.weather-strip{display:grid;grid-template-columns:repeat(5,1fr);gap:1px;overflow:hidden;margin-top:16px}.weather-strip div{padding:16px;background:#fff}.weather-strip span{display:block;font-size:12px;color:#667d8e}.weather-strip strong{display:block;margin-top:6px}.notes{font-size:12px;line-height:1.7;color:#607385;margin:18px 4px 0}@media(max-width:720px){body{padding:16px}.top{display:block}.source-time{text-align:left;margin-top:10px}.summary,.comparison{grid-template-columns:1fr}.weather-strip{grid-template-columns:1fr 1fr}.weather-strip div:last-child{grid-column:1/-1}.top h1{font-size:23px}}
</style></head><body><main class="dashboard">
<header class="top"><div><h1>室内外空气质量看板</h1><p>$deviceName · $location</p></div><div class="source-time">生成时间 $generated</div></header>
<section class="summary" aria-label="室内外概览"><article class="summary-card"><div class="eyebrow">$indoorEyebrow</div><h2>设备 AQI</h2><div class="aqi">$(Format-AeroValue $Data.airQuality '' 1)</div><div class="aqi-label">设备时间 $deviceTime</div></article><article class="summary-card"><div class="eyebrow">室外网络参照</div><h2>$(& $encode $ReferenceData.Name)</h2><div class="aqi">$(Format-AeroValue $ReferenceData.UsAqi '' 0)</div><div class="aqi-label">US AQI · $referenceStatus · $referenceTime</div></article></section>
<section class="comparison" aria-label="室内外指标比较">$($comparisonCards -join '')</section>
<section class="weather-strip" aria-label="西太湖天气"><div><span>天气</span><strong>$(& $encode $ReferenceData.WeatherDescription)</strong></div><div><span>体感温度</span><strong>$(Format-AeroValue $ReferenceData.ApparentTemperature '°C' 1)</strong></div><div><span>风速</span><strong>$(Format-AeroValue $ReferenceData.WindSpeed 'km/h' 1)</strong></div><div><span>降水</span><strong>$(Format-AeroValue $ReferenceData.Precipitation 'mm' 1)</strong></div><div><span>室内 CO₂</span><strong>$(Format-AeroValue $Data.co2 'ppm' 0)</strong></div></section>
<p class="notes">$sampleNote 室内数据来自 AeroPulse 设备 API。室外参照为常州西太湖坐标附近的 Open-Meteo 天气模型和 CAMS 空气质量模型，不是常州官方监测站实测。温度、湿度、PM2.5、PM10可作为环境趋势参照；AeroPulse 设备 AQI 与室外 US AQI 口径不同，不做差值比较。</p>
</main></body></html>
"@
}

function New-AeroMultiHtmlReport {
    param($Config, [array]$Readings, $ReferenceData, [switch]$IsSample)
    $encode = { param($s) [Net.WebUtility]::HtmlEncode([string]$s) }
    $tableRows = foreach ($reading in $Readings) {
        $device = $reading.device
        $data = $reading.data
        $name = & $encode $device.DeviceName
        $group = & $encode $device.Group
        $location = & $encode $device.Location
        $aqiInfo = Get-AqiDisplayInfo -Value $data.airQuality
        @"
<tr><td style="padding:10px;border-top:1px solid #e2e8f0"><strong>$name</strong><br><span style="font-size:11px;color:#64748b">$location</span></td><td style="padding:10px;border-top:1px solid #e2e8f0">$group</td><td style="padding:10px;border-top:1px solid #e2e8f0;text-align:right"><strong style="color:$($aqiInfo.Color)">$(Format-AeroValue $data.airQuality '' 0)</strong><br><span style="font-size:10px;color:#64748b">$($aqiInfo.Level)</span></td><td style="padding:10px;border-top:1px solid #e2e8f0;text-align:right">$(Format-AeroValue $data.pm25 '' 1)</td><td style="padding:10px;border-top:1px solid #e2e8f0;text-align:right">$(Format-AeroValue $data.pm10 '' 1)</td><td style="padding:10px;border-top:1px solid #e2e8f0;text-align:right">$(Format-AeroValue $data.co2 '' 0)</td><td style="padding:10px;border-top:1px solid #e2e8f0;text-align:right">$(Format-AeroValue $data.temperature '°C' 1)<br>$(Format-AeroValue $data.humidity '%' 0)</td></tr>
"@
    }
    $sampleLabel = if ($IsSample) { ' · 示例数据' } else { '' }
    $referenceText = if ($ReferenceData.Available) {
        "$(& $encode $ReferenceData.Name)：$(& $encode $ReferenceData.WeatherDescription)，$(Format-AeroValue $ReferenceData.Temperature '°C' 1)，湿度 $(Format-AeroValue $ReferenceData.Humidity '%' 0)，PM2.5 $(Format-AeroValue $ReferenceData.Pm25 'µg/m³' 1)，PM10 $(Format-AeroValue $ReferenceData.Pm10 'µg/m³' 1)，US AQI $(Format-AeroValue $ReferenceData.UsAqi '' 0)"
    } else { '常州西太湖室外网络参照暂不可用。' }
    $dataTimes = @($Readings | ForEach-Object { [long]$_.data.dataTime })
    $latestDataTime = if ($dataTimes.Count) { ($dataTimes | Measure-Object -Maximum).Maximum } else { $null }
    $dataUpdated = ConvertFrom-AeroUnixMillisecondsLabel -Value $latestDataTime -TimeZoneId $Config.TimeZoneId
    $generated = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    return @"
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AeroPulse 5台设备空气质量日报</title></head>
<body style="margin:0;background:#eef2f7;font-family:'Segoe UI','Microsoft YaHei',Arial,sans-serif;color:#0f172a"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="padding:24px 12px"><tr><td align="center"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:860px;background:#fff;border-radius:16px;overflow:hidden"><tr><td style="background:#0f3b68;color:#fff;padding:24px 28px"><div style="font-size:13px;color:#c9def2">AeroPulse 每日空气质量$sampleLabel</div><div style="font-size:24px;font-weight:700;margin-top:6px">5台设备概览</div><div style="font-size:13px;color:#c9def2;margin-top:6px">设备数据更新时间：$dataUpdated</div></td></tr><tr><td style="padding:18px 22px 8px"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="font-size:13px"><thead><tr style="color:#64748b"><th style="padding:10px;text-align:left">设备</th><th style="padding:10px;text-align:left">分组</th><th style="padding:10px;text-align:right">AQI</th><th style="padding:10px;text-align:right">PM2.5</th><th style="padding:10px;text-align:right">PM10</th><th style="padding:10px;text-align:right">CO₂</th><th style="padding:10px;text-align:right">温湿度</th></tr></thead><tbody>$($tableRows -join '')</tbody></table></td></tr><tr><td style="padding:14px 28px 20px"><div style="background:#eef7f4;border-left:4px solid #16856b;border-radius:8px;padding:14px 16px;font-size:13px;line-height:1.8;color:#24433d"><strong>室外参照</strong><br>$referenceText</div></td></tr><tr><td style="border-top:1px solid #e2e8f0;padding:16px 28px 22px;font-size:11px;line-height:1.6;color:#64748b">设备 AQI 与室外 US AQI 口径不同，不直接比较。室外数据来自 Open-Meteo 天气模型和 CAMS 空气质量模型，不是常州官方监测站实测。<br>设备数据更新时间：$dataUpdated；页面生成时间：$generated</td></tr></table></td></tr></table></body></html>
"@
}

function Get-ReferenceComparisonState {
    param($Value, $ReferenceValue)
    $current = Get-AeroNumber -Value $Value
    $reference = Get-AeroNumber -Value $ReferenceValue
    if ($null -eq $current -or $null -eq $reference -or $reference -le 0) {
        return [pscustomobject]@{ State='unavailable'; Symbol='—'; Label='无可用参照'; Percent=$null }
    }
    $percent = 100 * ($current - $reference) / $reference
    if ($current -lt $reference) {
        return [pscustomobject]@{ State='lower'; Symbol='↓'; Label=('低于参照 {0:F1}%' -f [Math]::Abs($percent)); Percent=$percent }
    }
    if ($percent -le 10) {
        $label = if ([Math]::Abs($percent) -lt 0.05) { '与参照相同' } else { '高于参照 {0:F1}%' -f $percent }
        return [pscustomobject]@{ State='caution'; Symbol='!'; Label=$label; Percent=$percent }
    }
    return [pscustomobject]@{ State='warning'; Symbol='⚠'; Label=('高于参照 {0:F1}% · 警告' -f $percent); Percent=$percent }
}

function Get-AqiDisplayInfo {
    param($Value)
    $number = Get-AeroNumber -Value $Value
    if ($null -eq $number) {
        return [pscustomobject]@{ Class='aqi-unknown'; Color='#64748b'; Range='无数据'; Level='无法分级'; Advice='当前没有可用的 AQI 数值。' }
    }
    if ($number -le 50) { return [pscustomobject]@{ Class='aqi-good'; Color='#14804a'; Range='0–50'; Level='优'; Advice='空气质量令人满意，基本无污染，可正常户外活动。' } }
    if ($number -le 100) { return [pscustomobject]@{ Class='aqi-fair'; Color='#b07a00'; Range='51–100'; Level='良'; Advice='空气质量可接受，极少数异常敏感人群应减少户外活动。' } }
    if ($number -le 150) { return [pscustomobject]@{ Class='aqi-light'; Color='#e56a18'; Range='101–150'; Level='轻度污染'; Advice='易感人群症状轻微加剧，儿童、老人及呼吸系统疾病患者应减少长时间高强度户外锻炼。' } }
    if ($number -le 200) { return [pscustomobject]@{ Class='aqi-medium'; Color='#d92d20'; Range='151–200'; Level='中度污染'; Advice='进一步加剧易感人群症状，可能影响健康人群心肺与呼吸系统，建议减少户外运动。' } }
    if ($number -le 300) { return [pscustomobject]@{ Class='aqi-heavy'; Color='#7b3fb3'; Range='201–300'; Level='重度污染'; Advice='心脏病和肺病患者症状显著加剧，一般人群普遍出现不适，应尽量留在室内。' } }
    return [pscustomobject]@{ Class='aqi-severe'; Color='#8b1e3f'; Range='>300'; Level='严重污染'; Advice='健康人群运动耐受力降低，有明显强烈症状，建议停止户外活动。' }
}

function New-AqiValueHtml {
    param($Value, [string]$Context = 'AQI')
    $info = Get-AqiDisplayInfo -Value $Value
    $valueText = Format-AeroValue -Value $Value -Digits 0
    $encode = { param($s) [Net.WebUtility]::HtmlEncode([string]$s) }
    $aria = & $encode "$Context $valueText，$($info.Level)。$($info.Advice)"
    $range = & $encode $info.Range
    $level = & $encode $info.Level
    $advice = & $encode $info.Advice
    return "<span class='aqi-number $($info.Class)' aria-label='$aria'>$valueText<span class='aqi-tooltip' role='tooltip'><strong>$range · $level</strong><br>$advice</span></span>"
}

function Get-TvocDisplayInfo {
    param($Value)
    $number = Get-AeroNumber -Value $Value
    if ($null -eq $number) {
        return [pscustomobject]@{ Class='tvoc-unknown'; Color='#64748b'; Range='无数据'; Level='无法判断'; Advice='当前没有可用的 TVOC Index 数值。' }
    }
    if ($number -lt 100) { return [pscustomobject]@{ Class='tvoc-fresh'; Color='#14804a'; Range='<100'; Level='相对清新'; Advice='空气相对清新，继续保持当前通风和污染源控制。' } }
    if ($number -lt 200) { return [pscustomobject]@{ Class='tvoc-baseline'; Color='#b07a00'; Range='100–199'; Level='日常基准区'; Advice='100左右代表设备学习到的该房间日常平均基准水平，建议关注持续变化趋势。' } }
    if ($number -le 500) { return [pscustomobject]@{ Class='tvoc-high'; Color='#d92d20'; Range='200–500'; Level='明显偏高'; Advice='当前空气中的挥发性气体明显高于平时基准。如果刚打扫、装修，或使用清洁剂、出现动物粪便，指数可能瞬间升到400以上；开窗通风十几分钟一般会恢复。若长时间不降，应重点排查家具或装修污染。' } }
    return [pscustomobject]@{ Class='tvoc-severe'; Color='#8b1e3f'; Range='>500'; Level='严重偏高'; Advice='TVOC Index 严重偏高。立即加强通风并停止使用可能的挥发性污染源；若持续不降，重点排查家具、装修材料、清洁剂或其他化学品来源。' }
}

function New-TvocValueHtml {
    param($Value, [string]$Context = 'TVOC Index')
    $info = Get-TvocDisplayInfo -Value $Value
    $valueText = Format-AeroValue -Value $Value -Digits 0
    $encode = { param($s) [Net.WebUtility]::HtmlEncode([string]$s) }
    $aria = & $encode "$Context $valueText，$($info.Level)。$($info.Advice)"
    $range = & $encode $info.Range
    $level = & $encode $info.Level
    $advice = & $encode $info.Advice
    return "<span class='aqi-number tvoc-number $($info.Class)' style='color:$($info.Color);font-size:inherit' aria-label='$aria'>$valueText<span class='aqi-tooltip' style='color:#fff;font-size:12px' role='tooltip'><strong>$range · $level</strong><br>$advice</span></span>"
}

function Get-Co2DisplayInfo {
    param($Value)
    $number = Get-AeroNumber -Value $Value
    if ($null -eq $number) {
        return [pscustomobject]@{ Class='co2-unknown'; Color='#64748b'; Range='无数据'; Level='无法判断'; Advice='当前没有可用的 CO₂ 浓度数据。' }
    }
    if ($number -lt 350) { return [pscustomobject]@{ Class='co2-low'; Color='#14804a'; Range='<350 ppm'; Level='低于常见室外范围'; Advice='数值低于常见室外新鲜空气范围，建议结合环境情况确认传感器读数和基线。' } }
    if ($number -le 450) { return [pscustomobject]@{ Class='co2-fresh'; Color='#14804a'; Range='350–450 ppm'; Level='室外新鲜空气水平'; Advice='非常清新，接近室外空气良好时开窗后的水平。' } }
    if ($number -le 1000) { return [pscustomobject]@{ Class='co2-normal'; Color='#b07a00'; Range='451–1000 ppm'; Level='良好 / 正常'; Advice='空气流通顺畅，通常令人感觉清醒舒适。' } }
    if ($number -le 2000) { return [pscustomobject]@{ Class='co2-light'; Color='#e56a18'; Range='1001–2000 ppm'; Level='轻度浑浊'; Advice='可能开始觉得有点闷，容易犯困、注意力下降、工作效率降低，建议开窗或增加新风通风。' } }
    if ($number -le 5000) { return [pscustomobject]@{ Class='co2-heavy'; Color='#d92d20'; Range='2001–5000 ppm'; Level='严重浑浊'; Advice='可能出现明显憋闷、头晕、头痛、心率加快或嗜睡，应立即开窗换气并检查通风系统。' } }
    return [pscustomobject]@{ Class='co2-severe'; Color='#8b1e3f'; Range='>5000 ppm'; Level='极严重'; Advice='CO₂ 浓度极高，应立即离开或强制通风，并检查新风、排风和人员密度。' }
}

function New-Co2ValueHtml {
    param($Value, [string]$Context = 'CO₂')
    $info = Get-Co2DisplayInfo -Value $Value
    $valueText = Format-AeroValue -Value $Value -Digits 0
    $encode = { param($s) [Net.WebUtility]::HtmlEncode([string]$s) }
    $aria = & $encode "$Context $valueText ppm，$($info.Level)。$($info.Advice)"
    $range = & $encode $info.Range
    $level = & $encode $info.Level
    $advice = & $encode $info.Advice
    return "<span class='aqi-number co2-number $($info.Class)' style='color:$($info.Color);font-size:inherit' aria-label='$aria'>$valueText<span class='aqi-tooltip' style='color:#fff;font-size:12px' role='tooltip'><strong>$range · $level</strong><br>$advice</span></span>"
}

function New-ReferenceMetricTile {
    param(
        [string]$Label,
        $Value,
        $ReferenceValue,
        [string]$Unit,
        [int]$Digits = 1
    )
    $state = Get-ReferenceComparisonState -Value $Value -ReferenceValue $ReferenceValue
    $valueText = Format-AeroValue -Value $Value -Unit $Unit -Digits $Digits
    $referenceText = Format-AeroValue -Value $ReferenceValue -Unit $Unit -Digits $Digits
    return "<div class='metric-tile $($state.State)'><span>$Label</span><strong>$valueText</strong><small>当地参照 $referenceText</small><em class='indicator'><b>$($state.Symbol)</b> $($state.Label)</em></div>"
}

function New-AeroMultiDashboard {
    param($Config, [array]$Readings, $ReferenceData, [switch]$IsSample)
    $encode = { param($s) [Net.WebUtility]::HtmlEncode([string]$s) }
    $aqiValues = @($Readings | ForEach-Object { Get-AeroNumber -Value $_.data.airQuality })
    $highestAqi = if ($aqiValues.Count) { ($aqiValues | Measure-Object -Maximum).Maximum } else { $null }
    $highestAqiHtml = New-AqiValueHtml -Value $highestAqi -Context '最高设备 AQI'
    $outdoorAqiHtml = New-AqiValueHtml -Value $ReferenceData.UsAqi -Context '西太湖室外 US AQI'
    $deviceCards = foreach ($reading in $Readings) {
        $device = $reading.device
        $data = $reading.data
        $status = if ([int]$device.DeviceStatus -eq 1) { '在线' } elseif ([int]$device.DeviceStatus -eq 0) { '离线' } else { '状态未知' }
        $groupClass = if ([string]$device.Group -eq '有过滤') { 'filtered' } elseif ([string]$device.Group -eq '无过滤') { 'unfiltered' } else { 'dome' }
        $pm25Tile = New-ReferenceMetricTile -Label 'PM2.5' -Value $data.pm25 -ReferenceValue $ReferenceData.Pm25 -Unit 'µg/m³' -Digits 0
        $pm10Tile = New-ReferenceMetricTile -Label 'PM10' -Value $data.pm10 -ReferenceValue $ReferenceData.Pm10 -Unit 'µg/m³' -Digits 0
        $temperatureTile = New-ReferenceMetricTile -Label '温度' -Value $data.temperature -ReferenceValue $ReferenceData.Temperature -Unit '°C' -Digits 1
        $humidityTile = New-ReferenceMetricTile -Label '湿度' -Value $data.humidity -ReferenceValue $ReferenceData.Humidity -Unit '%' -Digits 0
        $deviceAqiHtml = New-AqiValueHtml -Value $data.airQuality -Context "$($device.DeviceName) 设备 AQI"
        $tvocHtml = New-TvocValueHtml -Value $data.tvoc -Context "$($device.DeviceName) TVOC Index"
        $co2Html = New-Co2ValueHtml -Value $data.co2 -Context "$($device.DeviceName) CO₂"
        @"
<article class="device-card $groupClass"><div class="device-head"><div><span class="group">Group：$(& $encode $device.Group)</span><h2>$(& $encode $device.DeviceName)</h2><p>$(& $encode $device.Location)</p></div><span class="status">$status</span></div><div class="device-aqi"><span>设备 AQI</span><strong>$deviceAqiHtml</strong><small>悬浮数字查看分级说明；与室外 US AQI 口径不同，不比较</small></div><div class="metric-grid">$pm25Tile$pm10Tile<div class="metric-tile co2-tile"><span>CO₂(ppm)</span><strong>$co2Html</strong><small>悬浮数字查看空气状况与建议</small></div><div class="metric-tile tvoc-tile"><span>TVOC(Index)</span><strong>$tvocHtml</strong><small>悬浮数字查看解释与建议</small></div>$temperatureTile$humidityTile</div></article>
"@
    }
    $barItems = @($Readings | ForEach-Object { [pscustomobject]@{ Label=$_.device.DeviceName; Group=$_.device.Group; Value=(Get-AeroNumber -Value $_.data.pm25); Kind='indoor' } })
    if ($ReferenceData.Available) { $barItems += [pscustomobject]@{ Label='西太湖室外网络参照'; Group='室外模型'; Value=(Get-AeroNumber -Value $ReferenceData.Pm25); Kind='outdoor' } }
    $validPm = @($barItems | Where-Object { $null -ne $_.Value } | ForEach-Object { $_.Value })
    $maxPm = if ($validPm.Count) { [Math]::Max(1, ($validPm | Measure-Object -Maximum).Maximum) } else { 1 }
    $bars = foreach ($item in $barItems) {
        $valueText = Format-AeroValue $item.Value 'µg/m³' 1
        $width = if ($null -eq $item.Value) { 0 } else { [Math]::Max(2, [Math]::Min(100, (100 * $item.Value / $maxPm))) }
        $barClass = if ($item.Kind -eq 'outdoor') { 'bar outdoor' } else { 'bar' }
        @"
<div class="bar-row"><div class="bar-label"><strong>$(& $encode $item.Label)</strong><span>$(& $encode $item.Group)</span></div><div class="track"><div class="$barClass" style="width:$($width.ToString('F1',[Globalization.CultureInfo]::InvariantCulture))%"></div></div><div class="bar-value">$valueText</div></div>
"@
    }
    $sampleText = if ($IsSample) { '设备数值来自截图样例，仅用于搭建五设备界面；配置 API 凭据后会自动读取五台设备实时值。' } else { '设备数值来自 AeroPulse API。' }
    $referenceStatus = if ($ReferenceData.Available) { "$(& $encode $ReferenceData.WeatherDescription) · $(Format-AeroValue $ReferenceData.Temperature '°C' 1) · 湿度 $(Format-AeroValue $ReferenceData.Humidity '%' 0)" } else { '网络参照暂不可用' }
    $pm25WarningCount = @($Readings | Where-Object { (Get-ReferenceComparisonState $_.data.pm25 $ReferenceData.Pm25).State -eq 'warning' }).Count
    $pm10WarningCount = @($Readings | Where-Object { (Get-ReferenceComparisonState $_.data.pm10 $ReferenceData.Pm10).State -eq 'warning' }).Count
    $temperatureWarningCount = @($Readings | Where-Object { (Get-ReferenceComparisonState $_.data.temperature $ReferenceData.Temperature).State -eq 'warning' }).Count
    $humidityWarningCount = @($Readings | Where-Object { (Get-ReferenceComparisonState $_.data.humidity $ReferenceData.Humidity).State -eq 'warning' }).Count
    $co2HighCount = @($Readings | Where-Object { (Get-AeroNumber $_.data.co2) -ge 1000 }).Count
    $adviceItems = @()
    if (($pm25WarningCount + $pm10WarningCount) -gt 0) { $adviceItems += "<li><strong>颗粒物：</strong>$pm25WarningCount 台 PM2.5、$pm10WarningCount 台 PM10 超过室外参照10%。检查门窗渗漏和扬尘源，清洁或更换滤芯；室外颗粒物较高时优先关闭门窗并加强内循环过滤。</li>" }
    else { $adviceItems += '<li><strong>颗粒物：</strong>当前设备未出现超过室外参照10%的红色警告。继续保持过滤器清洁，避免室内扬尘。</li>' }
    if ($temperatureWarningCount -gt 0) { $adviceItems += "<li><strong>温度：</strong>$temperatureWarningCount 台设备比室外高10%以上。减少设备热源，适当调整空调；只在室外颗粒物较低时短时通风降温。</li>" }
    if ($humidityWarningCount -gt 0) { $adviceItems += "<li><strong>湿度：</strong>$humidityWarningCount 台设备比室外高10%以上。检查潮湿源和冷凝水，必要时使用除湿设备。</li>" }
    if ($co2HighCount -gt 0) { $adviceItems += "<li><strong>CO₂：</strong>$co2HighCount 台设备达到或超过 1000 ppm。选择室外颗粒物较低的时段增加新风或短时通风。</li>" }
    else { $adviceItems += '<li><strong>CO₂与TVOC：</strong>没有对应的室外参照。优先减少人员密集、清洁剂和挥发性材料来源；需要通风时同时关注室外 PM2.5。</li>' }
    $dataTimes = @($Readings | ForEach-Object { [long]$_.data.dataTime })
    $latestDataTime = if ($dataTimes.Count) { ($dataTimes | Measure-Object -Maximum).Maximum } else { $null }
    $dataUpdated = ConvertFrom-AeroUnixMillisecondsLabel -Value $latestDataTime -TimeZoneId $Config.TimeZoneId
    $generated = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $runStartedAt = if ($env:AEROPULSE_ACTION_STARTED_AT) { [string]$env:AEROPULSE_ACTION_STARTED_AT } else { $generated }
    $runTimeLabel = if ($env:AEROPULSE_ACTION_STARTED_AT) { 'GitHub Actions启动时间' } else { '页面生成时间' }
    $runStartedAtHtml = & $encode $runStartedAt
    $document = @"
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="300"><title>AeroPulse 5台设备空气质量看板</title><style>
:root{font-family:"Segoe UI","Microsoft YaHei",Arial,sans-serif;background:#eef3f7;color:#13263a}*{box-sizing:border-box}body{margin:0;background:linear-gradient(135deg,#eef3f7,#e4eef2);padding:28px}.dashboard{max-width:1180px;margin:auto}.top{display:flex;justify-content:space-between;gap:20px;align-items:flex-end;margin-bottom:18px}.top h1{margin:0 0 6px;font-size:28px}.top p,.generated{margin:0;color:#607385}.generated{text-align:right;font-size:13px}.overview{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-bottom:12px}.legend,.aqi-scale{display:flex;gap:10px;flex-wrap:wrap;margin:0 0 12px;font-size:12px}.legend span,.indicator,.aqi-scale span{border-radius:999px;padding:5px 9px;font-style:normal}.legend .lower,.metric-tile.lower .indicator{background:#e5f6ed;color:#137a4b}.legend .caution,.metric-tile.caution .indicator{background:#fff4cf;color:#8a5b00}.legend .warning,.metric-tile.warning .indicator{background:#fde4e1;color:#b42318}.aqi-good,.aqi-number.aqi-good{color:#14804a}.aqi-fair,.aqi-number.aqi-fair{color:#b07a00}.aqi-light,.aqi-number.aqi-light{color:#e56a18}.aqi-medium,.aqi-number.aqi-medium{color:#d92d20}.aqi-heavy,.aqi-number.aqi-heavy{color:#7b3fb3}.aqi-severe,.aqi-number.aqi-severe{color:#8b1e3f}.aqi-unknown,.aqi-number.aqi-unknown{color:#64748b}.aqi-scale .aqi-good{background:#e5f6ed}.aqi-scale .aqi-fair{background:#fff4cf}.aqi-scale .aqi-light{background:#ffeadb}.aqi-scale .aqi-medium{background:#fde4e1}.aqi-scale .aqi-heavy{background:#f0e5f8}.aqi-scale .aqi-severe{background:#f2e1e6}.aqi-number{position:relative;display:inline-block;cursor:help}.aqi-tooltip{visibility:hidden;opacity:0;position:absolute;z-index:20;top:calc(100% + 10px);left:50%;transform:translateX(-50%);width:300px;max-width:80vw;padding:12px 14px;border-radius:10px;background:#13263a;color:#fff;font-size:12px;font-weight:400;line-height:1.55;text-align:left;box-shadow:0 10px 28px rgba(0,0,0,.22);pointer-events:none;transition:opacity .15s ease}.aqi-number:hover .aqi-tooltip{visibility:visible;opacity:1}.overview article,.device-card,.chart,.advice,.weather{background:#fff;border:1px solid #d9e4ec;border-radius:16px;box-shadow:0 9px 24px rgba(25,53,74,.07)}.overview article{padding:18px}.overview span,.metric-grid span,.device-aqi span,.bar-label span,.weather span{display:block;font-size:12px;color:#687f90}.overview .aqi-number,.device-aqi .aqi-number{font-size:inherit}.overview .aqi-tooltip,.device-aqi .aqi-tooltip{font-size:12px;color:#fff}.aqi-tooltip strong{display:inline!important;font-size:12px!important;margin:0!important;color:#fff}.overview strong{display:block;font-size:30px;margin-top:7px}.devices{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.device-card{padding:19px}.device-head{display:flex;justify-content:space-between;gap:12px}.device-head h2{font-size:17px;margin:5px 0}.device-head p{font-size:12px;color:#607385;margin:0}.group,.status{font-size:11px;color:#416c61}.device-aqi{margin:17px 0 13px}.device-aqi strong{display:block;font-size:36px}.device-aqi small{display:block;color:#607385}.metric-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:9px}.metric-tile{background:#f3f7f9;border-radius:9px;padding:10px}.metric-tile strong{display:block;margin-top:5px;font-size:15px}.metric-tile small{display:block;margin-top:5px;color:#607385}.metric-tile .indicator{display:inline-block;margin-top:8px;font-size:11px}.analysis-row{display:grid;grid-template-columns:minmax(0,2fr) minmax(290px,1fr);gap:16px;margin-top:18px}.chart,.advice{padding:20px}.chart h2,.advice h2{font-size:18px;margin:0 0 18px}.advice ul{margin:0;padding-left:20px}.advice li{margin:0 0 14px;line-height:1.65}.bar-row{display:grid;grid-template-columns:200px 1fr 90px;gap:12px;align-items:center;margin:12px 0}.bar-label strong{font-size:13px}.track{height:12px;background:#edf2f5;border-radius:8px;overflow:hidden}.bar{height:100%;background:#267f9d;border-radius:8px}.bar.outdoor{background:#3d8b6f}.bar-value{text-align:right;font-weight:600}.weather{display:grid;grid-template-columns:repeat(5,1fr);margin-top:18px;overflow:hidden}.weather div{padding:16px}.weather strong{display:block;margin-top:5px}.notes{font-size:12px;line-height:1.7;color:#607385;margin:16px 4px 0}@media(max-width:760px){body{padding:14px}.top{display:block}.generated{text-align:left;margin-top:8px}.overview{grid-template-columns:1fr}.devices{grid-template-columns:1fr}.analysis-row{grid-template-columns:1fr}.bar-row{grid-template-columns:1fr}.bar-value{text-align:left}.weather{grid-template-columns:1fr 1fr}.metric-grid{grid-template-columns:1fr 1fr}.top h1{font-size:23px}.aqi-tooltip{width:260px}}
</style></head><body><main class="dashboard"><header class="top"><div><h1>5台设备空气质量看板</h1><p>AeroPulse 室内设备与常州西太湖室外参照</p></div><div class="generated"><strong>$runTimeLabel：$runStartedAtHtml</strong><br><span>设备数据时间：$dataUpdated</span></div></header><section class="overview" aria-label="概览"><article><span>设备数量</span><strong>$($Readings.Count)</strong></article><article><span>最高设备 AQI</span><strong>$highestAqiHtml</strong></article><article><span>西太湖室外 US AQI</span><strong>$outdoorAqiHtml</strong></article></section><div class="aqi-scale" aria-label="AQI颜色分级"><span class="aqi-good">0–50 优</span><span class="aqi-fair">51–100 良</span><span class="aqi-light">101–150 轻度污染</span><span class="aqi-medium">151–200 中度污染</span><span class="aqi-heavy">201–300 重度污染</span><span class="aqi-severe">&gt;300 严重污染</span></div><div class="legend" aria-label="比较状态说明"><span class="lower">↓ 低于当地参照</span><span class="caution">! 高于参照0–10%</span><span class="warning">⚠ 超过参照10%警告</span></div><section class="devices" aria-label="设备详情">$($deviceCards -join '')</section><div class="analysis-row"><section class="chart" aria-label="PM2.5 横向比较"><h2>PM2.5 横向参照</h2>$($bars -join '')</section><aside class="advice" aria-label="降低数值建议"><h2>降低数值建议</h2><ul>$($adviceItems -join '')</ul></aside></div><section class="weather" aria-label="西太湖天气"><div><span>天气</span><strong>$referenceStatus</strong></div><div><span>体感温度</span><strong>$(Format-AeroValue $ReferenceData.ApparentTemperature '°C' 1)</strong></div><div><span>风速</span><strong>$(Format-AeroValue $ReferenceData.WindSpeed 'km/h' 1)</strong></div><div><span>降水</span><strong>$(Format-AeroValue $ReferenceData.Precipitation 'mm' 1)</strong></div><div><span>室外 PM10</span><strong>$(Format-AeroValue $ReferenceData.Pm10 'µg/m³' 1)</strong></div></section><p class="notes">$sampleText AQI 颜色按你提供的分级表显示，鼠标悬浮数字可查看健康影响与建议；AeroPulse AQI 的具体口径仍需向厂商确认。室外参照为 Open-Meteo 天气模型和 CAMS 空气质量模型，不是常州官方监测站实测。颜色仅表示相对当地参照的高低，不等同于健康等级；温湿度需结合室内舒适区判断。设备 AQI 与室外 US AQI 口径不同，不直接比较；截图单次数据不能用于判断过滤效果。</p></main></body></html>
"@
    $compactCss = @"
<style id="compact-layout">
body{padding:18px}.dashboard{max-width:1280px}.top{margin-bottom:12px}.top h1{font-size:26px;margin-bottom:3px}.top p,.generated{font-size:12px}.overview{gap:12px;margin-bottom:10px}.overview article{padding:13px 16px;border-radius:13px}.overview strong{font-size:27px;margin-top:3px}.aqi-scale,.legend{display:flex;gap:7px;margin-bottom:9px;font-size:11px}.aqi-scale span,.legend span,.indicator{padding:4px 8px}.devices{grid-template-columns:repeat(6,minmax(0,1fr));gap:14px}.device-card{grid-column:span 2;padding:16px;border-radius:15px;border-top:4px solid transparent;box-shadow:0 8px 22px rgba(25,53,74,.08)}.devices>.device-card:nth-child(4),.devices>.device-card:nth-child(5){grid-column:span 2}.device-card.filtered{border-top-color:#2f8f76}.device-card.unfiltered{border-top-color:#d28a2a}.device-card.dome{border-top-color:#7a63b7}.filtered .group{background:#e3f3ee;color:#216d5c}.unfiltered .group{background:#fff0dc;color:#9a5c12}.dome .group{background:#eee9f8;color:#65509d}.group{display:inline-block!important;padding:3px 7px;border-radius:999px}.device-head{gap:10px}.device-head h2{font-size:16px;margin:5px 0 3px}.device-head p{font-size:11px;line-height:1.35}.status{font-size:11px}.device-aqi{display:grid;grid-template-columns:auto auto 1fr;gap:9px;align-items:end;margin:11px 0}.device-aqi>span{align-self:center}.device-aqi>strong{font-size:31px;line-height:1}.device-aqi>small{font-size:10px;line-height:1.35}.metric-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}.metric-tile{padding:9px;border-radius:9px;min-width:0}.metric-tile strong{font-size:13px;margin-top:3px;white-space:nowrap}.metric-tile small{font-size:10px;line-height:1.25;margin-top:3px}.metric-tile .indicator{font-size:10px;line-height:1.25;margin-top:5px;padding:3px 6px}.aqi-tooltip{width:290px;padding:11px 13px}.analysis-row{gap:14px;margin-top:14px}.chart,.advice{padding:17px;border-radius:14px}.chart h2,.advice h2{font-size:17px;margin-bottom:12px}.advice ul{padding-left:18px}.advice li{font-size:12px;line-height:1.5;margin-bottom:9px}.bar-row{grid-template-columns:180px 1fr 85px;gap:10px;margin:9px 0}.weather{margin-top:14px;border-radius:14px}.weather div{padding:12px}.weather strong{font-size:13px}.notes{font-size:11px;line-height:1.55;margin-top:10px}
@media(max-width:1000px){.devices{grid-template-columns:repeat(2,minmax(0,1fr))}.device-card,.devices>.device-card:nth-child(4),.devices>.device-card:nth-child(5){grid-column:auto}.metric-grid{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media(max-width:680px){body{padding:10px}.top h1{font-size:22px}.overview{grid-template-columns:repeat(3,minmax(0,1fr));gap:7px}.overview article{padding:9px}.overview strong{font-size:21px}.devices{grid-template-columns:1fr}.metric-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.device-aqi{grid-template-columns:auto auto}.device-aqi>small{grid-column:1/-1}.analysis-row{grid-template-columns:1fr}.bar-row{grid-template-columns:1fr}.weather{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
"@
    $lockedDocument = $document.Replace('</head>', ($compactCss + '</head>'))
    return $lockedDocument.Replace('</body>', ((Get-AeroPageLockHtml) + '</body>'))
}

function Get-AeroPageLockHtml {
    return @'
<style>.page-lock{position:fixed;inset:0;z-index:9999;display:flex;align-items:center;justify-content:center;background:#10283dcc;backdrop-filter:blur(3px)}.page-lock-card{width:min(360px,calc(100vw - 36px));padding:24px;border-radius:16px;background:#fff;box-shadow:0 18px 55px #0006;text-align:center;color:#13263a}.page-lock-card h2{margin:0 0 8px}.page-lock-card p{margin:0 0 14px;color:#607385;font-size:13px}.page-lock-card input{width:100%;height:42px;box-sizing:border-box;border:1px solid #cbd8e1;border-radius:8px;padding:0 12px;font-size:16px}.page-lock-card button{margin-top:12px;width:100%;height:40px;border:0;border-radius:8px;background:#176b84;color:#fff;cursor:pointer}.page-lock-error{color:#b42318;font-size:12px;margin-top:8px;min-height:18px}body.page-locked>main{filter:blur(14px);pointer-events:none;user-select:none}</style>
<div class="page-lock" id="pageLock"><div class="page-lock-card"><h2>空气质量看板</h2><p>请输入访问密码后查看数据</p><input id="pageLockPassword" type="password" autocomplete="off" placeholder="访问密码"><button id="pageLockButton">解锁查看</button><div class="page-lock-error" id="pageLockError"></div></div></div>
<script>(function(){const hash='502f44464cdaf3d236edc43a3f3b5dcacdc1016550e1f5f82cb5f7ef3be2e5d2';document.body.classList.add('page-locked');const input=document.getElementById('pageLockPassword'),button=document.getElementById('pageLockButton'),error=document.getElementById('pageLockError');async function unlock(){const data=new TextEncoder().encode(input.value),buf=await crypto.subtle.digest('SHA-256',data),value=Array.from(new Uint8Array(buf)).map(x=>x.toString(16).padStart(2,'0')).join('');if(value===hash){document.body.classList.remove('page-locked');document.getElementById('pageLock').remove();sessionStorage.setItem('aeropulse-unlocked','1')}else{error.textContent='密码不正确';input.select()}}if(sessionStorage.getItem('aeropulse-unlocked')==='1'){document.body.classList.remove('page-locked');document.getElementById('pageLock').remove()}button.onclick=unlock;input.addEventListener('keydown',e=>{if(e.key==='Enter')unlock()})})();</script>
'@
}

function Update-AeroHistory {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][array]$Readings,
        [Parameter(Mandatory)]$ReferenceData,
        [Parameter(Mandatory)][string]$TimeZoneId
    )
    $historyDir = Split-Path $Path -Parent
    New-Item -ItemType Directory -Force -Path $historyDir | Out-Null
    $records = @()
    if (Test-Path -LiteralPath $Path) {
        try { $records = @(Get-Content -Raw -LiteralPath $Path -Encoding UTF8 | ConvertFrom-Json) }
        catch { $records = @() }
    }
    $now = Get-Date
    $cutoff = $now.ToUniversalTime().AddDays(-30)
    $fresh = foreach ($record in $records) {
        try {
            if ([DateTime]::Parse([string]$record.capturedAt).ToUniversalTime() -ge $cutoff) { $record }
        } catch { }
    }
    $deviceRows = foreach ($reading in $Readings) {
        $d = $reading.data
        [ordered]@{
            name = [string]$reading.device.DeviceName
            group = [string]$reading.device.Group
            location = [string]$reading.device.Location
            dataTime = [long]$d.dataTime
            airQuality = $d.airQuality
            pm25 = $d.pm25
            pm10 = $d.pm10
            co2 = $d.co2
            tvoc = $d.tvoc
            temperature = $d.temperature
            humidity = $d.humidity
        }
    }
    $newRecord = [ordered]@{
        capturedAt = $now.ToUniversalTime().ToString('o')
        capturedAtLocal = $now.ToString('yyyy-MM-dd HH:mm:ss')
        devices = @($deviceRows)
        reference = [ordered]@{
            name = [string]$ReferenceData.Name
            dataTime = [string]$ReferenceData.DataTime
            pm25 = $ReferenceData.Pm25
            pm10 = $ReferenceData.Pm10
            usAqi = $ReferenceData.UsAqi
        }
    }
    @($fresh) + @($newRecord) | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Path -Encoding UTF8
    return $newRecord
}

function Save-OutlookMail {
    param([string]$Recipient, [string]$Subject, [string]$HtmlBody, [switch]$SendNow)
    if (-not $Recipient) { throw 'config.json 中尚未设置 Recipient。' }
    try { $outlook = New-Object -ComObject Outlook.Application } catch { throw '无法启动经典 Outlook COM；请确认经典 Outlook 已安装并已登录。' }
    $mail = $outlook.CreateItem(0)
    $mail.To = $Recipient
    $mail.Subject = $Subject
    $mail.HTMLBody = $HtmlBody
    if ($SendNow) {
        $mail.Send()
        return 'sent'
    }
    $mail.Save()
    return 'draft'
}

function Test-AeroConfiguration {
    param($Config, [string]$ProjectRoot, [switch]$SkipCredentials)
    foreach ($name in @('ApiBaseUrl','DeviceName','Location','TimeZoneId','PublicKeyPath','SecretPath')) {
        if (-not $Config.$name) { throw "config.json 缺少 $name。" }
    }
    if (-not ($Config.PSObject.Properties.Name -contains 'Devices') -or @($Config.Devices).Count -lt 1) {
        throw 'config.json 缺少 Devices 设备清单。'
    }
    if (-not $Config.Reference -or -not $Config.Reference.Name -or $null -eq $Config.Reference.Latitude -or $null -eq $Config.Reference.Longitude -or -not $Config.Reference.ApiTimeZone) {
        throw 'config.json 缺少完整的 Reference 室外参照配置。'
    }
    if (-not $SkipCredentials) {
        if (-not $env:AEROPULSE_PUBLIC_KEY) {
            $publicKeyPath = ConvertTo-AbsoluteProjectPath -Path ([string]$Config.PublicKeyPath) -ProjectRoot $ProjectRoot
            if (-not (Test-Path -LiteralPath $publicKeyPath)) { throw "缺少 AeroPulse 公钥文件：$publicKeyPath" }
        }
    }
}

function Invoke-AeropulseDailyMail {
    param(
        [string]$ConfigPath,
        [string]$SampleDataPath,
        [switch]$UseLiveReference,
        [switch]$PreviewOnly,
        [switch]$Send
    )
    $projectRoot = if ((Split-Path $PSScriptRoot -Leaf) -eq 'src') {
        Split-Path $PSScriptRoot -Parent
    } else {
        $PSScriptRoot
    }
    if (-not $ConfigPath) { $ConfigPath = Join-Path $projectRoot 'config.json' }
    if (-not (Test-Path -LiteralPath $ConfigPath)) { throw '缺少 config.json；请复制 config.example.json 后填写非敏感配置。' }
    $config = Get-Content -Raw -LiteralPath $ConfigPath -Encoding UTF8 | ConvertFrom-Json
    Test-AeroConfiguration -Config $config -ProjectRoot $projectRoot -SkipCredentials:([bool]$SampleDataPath)

    if ($SampleDataPath) {
        $sample = Get-Content -Raw -LiteralPath $SampleDataPath -Encoding UTF8 | ConvertFrom-Json
        if ($sample.PSObject.Properties.Name -contains 'readings') { $readings = @($sample.readings) }
        else { $readings = @([pscustomobject]@{ device=$sample.device; data=$sample.data }) }
    } else {
        $credential = Get-AeroCredential -Config $config -ProjectRoot $projectRoot
        if ($env:AEROPULSE_PUBLIC_KEY) {
            $publicKey = [string]$env:AEROPULSE_PUBLIC_KEY
        } else {
            $publicKeyPath = ConvertTo-AbsoluteProjectPath -Path ([string]$config.PublicKeyPath) -ProjectRoot $projectRoot
            $publicKey = Get-Content -Raw -LiteralPath $publicKeyPath -Encoding UTF8
        }
        $token = Get-AeroAccessToken -Config $config -PublicKeyText $publicKey -Credential $credential
        $devices = Get-AeroConfiguredDevices -Config $config -PublicKeyText $publicKey -AccessToken $token
        $readings = foreach ($device in $devices) {
            $latest = Get-AeroLatestData -Config $config -PublicKeyText $publicKey -AccessToken $token -Device $device
            [pscustomobject]@{ device=$device; data=$latest }
        }
    }

    $hasSampleReference = $SampleDataPath -and ($sample.PSObject.Properties.Name -contains 'reference')
    if ($hasSampleReference -and -not $UseLiveReference) {
        $referenceData = $sample.reference
    } else {
        try { $referenceData = Get-WestTaihuReferenceData -Config $config }
        catch {
            Write-Warning $_.Exception.Message
            $referenceData = New-UnavailableReferenceData -Name ([string]$config.Reference.Name) -Message $_.Exception.Message
        }
    }

    $isSample = [bool]$SampleDataPath
    $html = New-AeroMultiHtmlReport -Config $config -Readings @($readings) -ReferenceData $referenceData -IsSample:$isSample
    $previewPath = Join-Path $projectRoot 'preview.html'
    Set-Content -LiteralPath $previewPath -Value $html -Encoding UTF8
    Write-Host "预览已生成：$previewPath"
    $dashboard = New-AeroMultiDashboard -Config $config -Readings @($readings) -ReferenceData $referenceData -IsSample:$isSample
    $dashboardPath = Join-Path $projectRoot 'dashboard.html'
    Set-Content -LiteralPath $dashboardPath -Value $dashboard -Encoding UTF8
    Write-Host "看板已生成：$dashboardPath"
    $siteDir = Join-Path $projectRoot 'site'
    New-Item -ItemType Directory -Force -Path $siteDir | Out-Null
    $siteIndexPath = Join-Path $siteDir 'index.html'
    $dashboard = $dashboard.Replace('</header>', '<nav class="history-link"><a href="history.html">历史记录与报表下载</a></nav></header>')
    Set-Content -LiteralPath $siteIndexPath -Value $dashboard -Encoding UTF8
    Write-Host "Pages 首页已生成：$siteIndexPath"
    $historyFile = if ($HistoryPath) { ConvertTo-AbsoluteProjectPath -Path $HistoryPath -ProjectRoot $projectRoot } else { Join-Path $projectRoot 'data\history.json' }
    if (-not $SampleDataPath) {
        Update-AeroHistory -Path $historyFile -Readings @($readings) -ReferenceData $referenceData -TimeZoneId $config.TimeZoneId | Out-Null
        Copy-Item -LiteralPath $historyFile -Destination (Join-Path $siteDir 'history.json') -Force
        Write-Host "历史数据已更新（保留最近30天）：$historyFile"
    }
    $historyPage = Join-Path $projectRoot 'history.html'
    if (Test-Path -LiteralPath $historyPage) { Copy-Item -LiteralPath $historyPage -Destination (Join-Path $siteDir 'history.html') -Force }
    if ($PreviewOnly) { return }

    $subjectDate = Get-Date -Format 'yyyy-MM-dd'
    $subject = "$($config.SubjectPrefix)｜5台设备｜$subjectDate"
    $result = Save-OutlookMail -Recipient ([string]$config.Recipient) -Subject $subject -HtmlBody $html -SendNow:$Send
    if ($result -eq 'sent') { Write-Host '邮件已通过本机经典 Outlook 发送。' }
    else { Write-Host '邮件已保存到本机经典 Outlook 草稿箱。' }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        Invoke-AeropulseDailyMail -ConfigPath $ConfigPath -SampleDataPath $SampleDataPath -UseLiveReference:$UseLiveReference -PreviewOnly:$PreviewOnly -Send:$Send -HistoryPath $HistoryPath
    } catch {
        Write-Error $_.Exception.Message
        exit 1
    }
}
