#requires -Version 5.1
[CmdletBinding()]
param([string]$OutputPath=".\output\gpo-inventory.json",[string]$Domain)
$ErrorActionPreference="Stop"
Import-Module GroupPolicy
Import-Module ActiveDirectory
$p=@{}; if($Domain){$p.Domain=$Domain}
$d=Get-ADDomain @p
$gpos=Get-GPO -All @p
$targets=@($d.DistinguishedName)+(Get-ADOrganizationalUnit -Filter * @p | Select-Object -Expand DistinguishedName)
$linkMap=@{}
foreach($target in $targets){
 try{
  $inh=Get-GPInheritance -Target $target @p
  foreach($l in $inh.GpoLinks){
   $id=([guid]$l.GpoId).Guid
   if(!$linkMap.ContainsKey($id)){$linkMap[$id]=@()}
   $linkMap[$id]+=[pscustomobject]@{Target=$target;DisplayName=$l.DisplayName;Enabled=[bool]$l.Enabled;Enforced=[bool]$l.Enforced;Order=$l.Order}
  }
 }catch{Write-Warning "Unable to read links for $target : $($_.Exception.Message)"}
}
$items=foreach($g in $gpos){
 $id=([guid]$g.Id).Guid; $links=@(); if($linkMap.ContainsKey($id)){$links=@($linkMap[$id])}
 [pscustomobject]@{
  Id=$id;DisplayName=$g.DisplayName;DomainName=$g.DomainName;GpoStatus=[string]$g.GpoStatus
  CreationTime=$g.CreationTime;ModificationTime=$g.ModificationTime;Owner=$g.Owner
  WmiFilter=$(if($g.WmiFilter){$g.WmiFilter.Name}else{$null})
  Description=$g.Description;Links=$links;LinkCount=$links.Count
  EnabledLinkCount=@($links|Where-Object Enabled).Count;Unlinked=($links.Count -eq 0)
 }
}
$result=[pscustomobject]@{GeneratedAt=(Get-Date).ToString("o");Domain=$d.DNSRoot;DomainDN=$d.DistinguishedName;DomainMode=[string]$d.DomainMode;GpoCount=@($items).Count;Gpos=@($items)}
$parent=Split-Path -Parent $OutputPath
if($parent -and !(Test-Path $parent)){New-Item -ItemType Directory -Path $parent -Force|Out-Null}
$result|ConvertTo-Json -Depth 8|Set-Content -Path $OutputPath -Encoding UTF8
Write-Host "Inventory saved: $OutputPath" -ForegroundColor Green
