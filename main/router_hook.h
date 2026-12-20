#pragma once
struct pbuf;
struct netif;
int tv_input(struct pbuf *, struct netif *);
#define LWIP_HOOK_IP4_INPUT(p, inp) tv_input((p),(inp))
