#include <stdio.h>
#include <stdlib.h>
#define S(n) void n(void){fputs("stub: " #n " called\n",stderr);abort();}
S(slirp_add_exec)
S(slirp_add_guestfwd)
S(slirp_add_hostfwd)
S(slirp_cleanup)
S(slirp_connection_info)
S(slirp_input)
S(slirp_new)
S(slirp_pollfds_fill)
S(slirp_pollfds_poll)
S(slirp_remove_hostfwd)
S(slirp_socket_can_recv)
S(slirp_socket_recv)
S(slirp_state_load)
S(slirp_state_save)
S(slirp_state_version)
