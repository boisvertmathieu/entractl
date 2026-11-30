# entractl ADSI bridge for Windows PowerShell 5.1 (also works with PowerShell 7).
# Read-only: it only runs LDAP searches through System.DirectoryServices,
# signed in as the current Windows user (Kerberos), like AD Explorer.
#
# entractl sends this file on standard input of "powershell.exe -Command -",
# joined into a single line (lines starting with # are dropped), so every
# statement must end with ';' unless it is followed by '}', and the file must
# contain neither double quotes nor non-ASCII characters.
# Protocol (all data base64-encoded, so only ASCII crosses the pipe):
#   I <defaultNamingContext> <dnsHostName> <DOMAIN\user>   connection info
#   E <dn>                                                  start of an entry
#   A <attribute> s|b <value>                               s: UTF-8 text, b: binary
#   M                                                       more results exist
#   D                                                       request done
#   X <message>                                             request failed
function entractlB64([string]$s) { return [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s)) };
function entractlStr([string]$s) { return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) };
function entractlRoot { if ($global:entractlServer) { return 'LDAP://' + $global:entractlServer + '/' }; return 'LDAP://' };
function entractlErr($rec) {
  $x = $rec.Exception;
  while ($x.InnerException) { $x = $x.InnerException };
  $m = [string]$x.Message;
  if ($x.ExtendedErrorMessage) { $m = $m + ' (' + [string]$x.ExtendedErrorMessage + ')' };
  [Console]::Out.WriteLine('X ' + (entractlB64 $m))
};
function entractlVal($v) {
  if ($v -is [byte[]]) { return 'b ' + [Convert]::ToBase64String($v) };
  if ($v -is [datetime]) {
    if ($v.Kind -eq [DateTimeKind]::Local) { $v = $v.ToUniversalTime() };
    $v = $v.ToString('yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture) + '.0Z'
  } elseif ($v -is [bool]) {
    if ($v) { $v = 'TRUE' } else { $v = 'FALSE' }
  };
  return 's ' + (entractlB64 ([string]$v))
};
function entractlInfo {
  if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { Write-Output 'ENTRACTL-CLM'; return };
  $ErrorActionPreference = 'Stop';
  try {
    $rd = [adsi]((entractlRoot) + 'RootDSE');
    $nc = [string]$rd.Properties['defaultNamingContext'].Value;
    $dc = [string]$rd.Properties['dnsHostName'].Value;
    $who = [string]$env:USERDOMAIN + '\' + [string]$env:USERNAME;
    [Console]::Out.WriteLine('I ' + (entractlB64 $nc) + ' ' + (entractlB64 $dc) + ' ' + (entractlB64 $who));
    [Console]::Out.WriteLine('D')
  } catch { entractlErr $_ };
  [Console]::Out.Flush()
};
function entractlSearch([string]$b, [string]$scope, [int]$limit, [string]$f, [string]$a) {
  $ErrorActionPreference = 'Stop';
  try {
    $ds = New-Object System.DirectoryServices.DirectorySearcher;
    $ds.SearchRoot = [adsi]((entractlRoot) + (entractlStr $b).Replace('/', '\/'));
    $ds.Filter = entractlStr $f;
    $ds.SearchScope = $scope;
    $ds.PageSize = 500;
    $ds.CacheResults = $false;
    if ($limit -gt 0) { $ds.SizeLimit = $limit + 1 };
    foreach ($n in (entractlStr $a).Split(',')) { if ($n) { [void]$ds.PropertiesToLoad.Add($n) } };
    $res = $ds.FindAll();
    $count = 0;
    foreach ($r in $res) {
      $count++;
      if ($limit -gt 0 -and $count -gt $limit) { [Console]::Out.WriteLine('M'); break };
      $dn = '';
      if ($r.Properties.Contains('distinguishedname')) { $dn = [string]$r.Properties['distinguishedname'][0] };
      [Console]::Out.WriteLine('E ' + (entractlB64 $dn));
      foreach ($name in $r.Properties.PropertyNames) {
        if ($name -eq 'adspath') { continue };
        foreach ($v in $r.Properties[$name]) { [Console]::Out.WriteLine('A ' + $name + ' ' + (entractlVal $v)) }
      }
    };
    $res.Dispose();
    [Console]::Out.WriteLine('D')
  } catch { entractlErr $_ };
  [Console]::Out.Flush()
};
