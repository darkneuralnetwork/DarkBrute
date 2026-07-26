# MikroTik RouterOS export (sample). Contains a deliberately weak config.
/user set admin password=""
/ip service
set telnet address=0.0.0.0/0 disabled=no
set www disabled=no
set ssh disabled=no strong-crypto=no
