#!/bin/bash
set -euo pipefail
# Only build inside the fresh workspace created by acceptance.py.
[[ $EUID != 0 && -f .koios-lab && ! -e vm && ! -L vm ]] || exit 1
for role in manager agent; do
 root=vm
 if [[ $role == agent ]]; then root=vm/agent; fi
 mkdir -p "$root"/{var/ossec,dev,proc,sys,tmp,bin,lib,lib64,etc,run}
 cp -L /lib64/ld-linux-x86-64.so.2 "$root/lib64/"
 cp -L /usr/lib/x86_64-linux-gnu/lib{resolv,c,m,pthread,rt,dl,z,nss_files}.so.* "$root/lib/"
 cp /usr/bin/busybox "$root/bin/"
 ln -sf busybox "$root/bin/sh"
 echo -e 'root:x:0:0:root:/:/bin/sh\nwazuh:x:500:500:wazuh:/var/ossec:/bin/sh' > "$root/etc/passwd"
 echo -e 'root:x:0:\nwazuh:x:500:' > "$root/etc/group"
 echo '127.0.0.1 localhost manager' > "$root/etc/hosts"
 cp -a "$role"/var/ossec/{VERSION.json,bin,lib,logs,queue,etc,ruleset,var} "$root/var/ossec/"
 mkdir -p "$root"/var/ossec/{tmp,stats,active-response/bin}
done
cat > vm/var/ossec/etc/ossec.conf <<'XML'
<ossec_config>
<global><jsonout_output>yes</jsonout_output><alerts_log>yes</alerts_log></global>
<indexer><enabled>no</enabled></indexer>
<alerts><log_alert_level>3</log_alert_level></alerts>
<remote><connection>secure</connection><port>1514</port><protocol>tcp</protocol></remote>
<ruleset><decoder_dir>ruleset/decoders</decoder_dir><rule_dir>ruleset/rules</rule_dir>
    <list>etc/lists/audit-keys</list>
    <list>etc/lists/amazon/aws-eventnames</list>
    <list>etc/lists/security-eventchannel</list>
    <list>etc/lists/malicious-ioc/malware-hashes</list>
    <list>etc/lists/malicious-ioc/malicious-ip</list>
    <list>etc/lists/malicious-ioc/malicious-domains</list>
</ruleset>
</ossec_config>
XML
cat > vm/agent/var/ossec/etc/ossec.conf <<'XML'
<ossec_config>
<client><auto_restart>no</auto_restart><server><address>127.0.0.1</address><port>1514</port><protocol>tcp</protocol></server><notify_time>5</notify_time><time-reconnect>10</time-reconnect></client>
<syscheck><disabled>no</disabled><frequency>30</frequency><scan_on_start>yes</scan_on_start><directories realtime="yes" check_all="yes">/watched</directories></syscheck>
<rootcheck><disabled>no</disabled><check_files>yes</check_files><check_trojans>no</check_trojans><check_sys>no</check_sys><check_dev>no</check_dev><check_pids>no</check_pids><check_ports>no</check_ports><check_if>no</check_if><rootkit_files>etc/lab-files.txt</rootkit_files></rootcheck>
</ossec_config>
XML
echo 'watched/marker.txt ! Koios lab marker ::/lab' > vm/agent/var/ossec/etc/lab-files.txt
chmod u+rx manager/var/ossec/templates
cp -a manager/var/ossec/templates vm/var/ossec/
touch vm/koios-disposable-guest
install -m755 "$(dirname "$0")/init" vm/init
(cd vm && find . -print0 | cpio --null -o --quiet --owner=0:0 -H newc) > root.cpio
