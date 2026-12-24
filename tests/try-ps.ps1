# Temporary: why does Windows PowerShell not find its own commands? Uses only .NET and Import-Module, which are always there.
$o = [Console]::Out
$o.WriteLine("PSTEST who: " + [Security.Principal.WindowsIdentity]::GetCurrent().Name + ", language mode " + $ExecutionContext.SessionState.LanguageMode)
$o.WriteLine("PSTEST PSModulePath of this process: " + [Environment]::GetEnvironmentVariable('PSModulePath'))
foreach ($t in 'Machine', 'User') { try { $o.WriteLine("PSTEST PSModulePath, " + $t + ": " + [Environment]::GetEnvironmentVariable('PSModulePath', $t)) } catch { $o.WriteLine("PSTEST PSModulePath, " + $t + ": " + $_.Exception.Message) } }
$m = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules"
foreach ($n in 'Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Management') {
  try { $o.WriteLine("PSTEST files of " + $n + ": " + [IO.Directory]::GetFileSystemEntries("$m\$n").Length) } catch { $o.WriteLine("PSTEST files of " + $n + ": " + $_.Exception.Message) }
  try { $x = Import-Module $n -PassThru -ErrorAction Stop; $o.WriteLine("PSTEST by name " + $n + ": " + $x.Path) } catch { $o.WriteLine("PSTEST by name " + $n + ": " + $_.Exception.GetType().Name + ": " + $_.Exception.Message) }
  try { $x = Import-Module "$m\$n\$n.psd1" -PassThru -ErrorAction Stop; $o.WriteLine("PSTEST by path " + $n + ": " + $x.Version) } catch { $o.WriteLine("PSTEST by path " + $n + ": " + $_.Exception.GetType().Name + ": " + $_.Exception.Message) }
}
