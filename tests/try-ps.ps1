# Temporary: why does Windows PowerShell not find its own commands? Uses only .NET and Import-Module, which are always there.
$o = [Console]::Out
function Say($what, $f) { try { $v = & $f; $o.WriteLine("PSTEST " + $what + ": " + ($v -join ' ; ')) } catch { $o.WriteLine("PSTEST " + $what + ": ERROR " + $_.Exception.GetType().Name + ": " + $_.Exception.Message) } }
Say 'who' { [Security.Principal.WindowsIdentity]::GetCurrent().Name }
Say 'version, home' { $PSVersionTable.PSVersion.ToString(); $PSHOME; $ExecutionContext.SessionState.LanguageMode }
Say 'PSModulePath of this process' { $env:PSModulePath }
Say 'PSModulePath of the machine, as it stands in the registry' { $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment'); $k.GetValue('PSModulePath', 'none', 'DoNotExpandEnvironmentNames') }
Say 'PSModulePath of the person' { [Environment]::GetEnvironmentVariable('PSModulePath', 'User') }
Say 'documents folder' { [Environment]::GetFolderPath('MyDocuments') }
$m = "$PSHOME\Modules"
Say 'folders in its own modules' { [IO.Directory]::GetDirectories($m).Length }
foreach ($n in 'Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Management') {
  Say "files of $n" { [IO.Directory]::GetFileSystemEntries("$m\$n").Length }
  Say "first bytes of $n.psd1" { [IO.File]::ReadAllText("$m\$n\$n.psd1").Length }
}
Say 'Get-ExecutionPolicy' { Get-ExecutionPolicy }
foreach ($n in 'Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Management') {
  Say "by path $n" { (Import-Module "$m\$n\$n.psd1" -PassThru -ErrorAction Stop).Version.ToString() }
  Say "by name $n" { (Import-Module $n -PassThru -ErrorAction Stop).Path }
}
try { Import-Module "$m\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1" -Force -ErrorAction Stop } catch { $o.WriteLine("PSTEST whole error: " + $_.FullyQualifiedErrorId + " | " + $_.Exception.ToString() + " | " + $_.ScriptStackTrace) }
Say 'Write-Output' { Write-Output works }
