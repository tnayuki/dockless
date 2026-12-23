// What a container kept in may still reach outside, through a helper process (egress.c).
#pragma once
#include <stdint.h>

#define EGRESS_NAMESERVER 0x0A59FFFDu  // 10.89.255.253: the helper's name server, as the guest has it

// the helper started, on this file of rules, writing what it connects and refuses to log (NULL: nowhere): before
// the sandbox; 0, or -1
int egress_start(const char *rules, const char *log);
int egress_on(void);
int egress_proxy_port(void);  // where a TCP connection it let through is made, on loopback
int egress_dns_port(void);    // the name server's UDP socket, on loopback
// the guest's TCP socket on loopback port from is to go to addr:port (host byte order): 0, or -1 not allowed
int egress_ask(uint32_t addr, int port, int from);
