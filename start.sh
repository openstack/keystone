#!/bin/bash

uwsgi --http-socket :5001 -w "keystone.server.wsgi:initialize_public_application()" -b 65535 --log-format "%(ltime) %(msecs) mcs: %(micros)"
