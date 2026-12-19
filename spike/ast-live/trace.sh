#!/bin/sh
# the SIP messages of the full log since line $1, digits masked
tail -n +"${1:-1}" /var/log/asterisk/full | sed -E 's/[0-9]{7,}/<n>/g'
