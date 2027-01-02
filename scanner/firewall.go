package main

import (
	"errors"
	"strings"
)

// Only fixed endpoint names and identifiers cross the elevation boundary.
func rules(undo bool) string {
	action := `
 if($existing -or $rule){throw 'Already present. Undo first.'}
 New-NetFirewallDynamicKeywordAddress -Id $id -Keyword $hostName -AutoResolve $true
 New-NetFirewallRule -Name $name -DisplayName ('De-Claude-Vaccum / '+$hostName) -Direction Outbound -Action Block -Profile Any -RemoteDynamicKeywordAddresses $id -Enabled True | Out-Null
 if(!(Get-NetFirewallRule -PolicyStore ActiveStore -Name $name)){throw 'Inactive'}
 `
	if undo {
		action = `
 if($rule){if($rule.DisplayName -ne ('De-Claude-Vaccum / '+$hostName)){throw 'Conflict'};Remove-NetFirewallRule -Name $name}
 if($existing){Remove-NetFirewallDynamicKeywordAddress -Id $id}
 `
	}
	return `$ErrorActionPreference='Stop'
 Import-Module ($PSHOME+'\Modules\NetSecurity\NetSecurity.psd1')
 $i=0
 foreach($hostName in ('` + endpoints + `'.Split(' '))){
 $i++
 $id='{da8cafe2-8ea5-4cf2-92ea-8c8e0200'+$i.ToString('0000')+'}'
 $name='DCV-14-'+$i
 $existing=Get-NetFirewallDynamicKeywordAddress -Id $id -ErrorAction SilentlyContinue
 $rule=Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
 if($existing -and $existing.Keyword -ne $hostName){throw 'Conflict'}
 ` + action + `
 }`
}
func elevation(undo bool) string {
	body := strings.ReplaceAll(rules(undo), "'", "''")
	return `$argsList='-NoProfile -NonInteractive -Command "'+'` + body + `'+'"'
 $p=Start-Process -FilePath ($PSHOME+'\powershell.exe') -WorkingDirectory ([Environment]::SystemDirectory) -Verb RunAs -ArgumentList $argsList -Wait -PassThru
 if($p.ExitCode -ne 0){exit 1}`
}
func firewall(undo bool) error {
	_, e := ps(elevation(undo))
	if e != nil {
		return errors.New("Firewall incomplete or cancelled. Use Undo to remove partial rules. / Firewall incompleto o cancelado. Usa Deshacer para quitar reglas parciales.")
	}
	return nil
}
