#!/bin/sh
case "${SSH_ORIGINAL_COMMAND:-}" in
    status|configure|test)
        exec /usr/local/libexec/r86s-monitor-alerts "$SSH_ORIGINAL_COMMAND"
        ;;
    *) exit 126 ;;
esac
