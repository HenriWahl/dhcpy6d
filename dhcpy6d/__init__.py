# DHCPy6d DHCPv6 Daemon
#
# Copyright (C) 2009-2024 Henri Wahl <henri@dhcpy6d.de>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA

"""Module dhcpy6d"""

import importlib
import socket
import socketserver
import struct
import sys

# Allows the tests to access the instances of the imported classes here.
_LAZY_EXPORTS = {
    'cfg': ('.config', 'cfg'),
    'collected_macs': ('.globals', 'collected_macs'),
    'IF_NAME': ('.globals', 'IF_NAME'),
    'IF_NUMBER': ('.globals', 'IF_NUMBER'),
    'NC': ('.globals', 'NC'),
    'OS': ('.globals', 'OS'),
    'timer': ('.globals', 'timer'),
    'colonify_ip6': ('.helpers', 'colonify_ip6'),
    'colonify_mac': ('.helpers', 'colonify_mac'),
    'correct_mac': ('.helpers', 'correct_mac'),
    'decompress_ip6': ('.helpers', 'decompress_ip6'),
    'NeighborCacheRecord': ('.helpers', 'NeighborCacheRecord'),
    'log': ('.log', 'log'),
    'volatile_store': ('.storage', 'volatile_store'),
}


def load_tests(loader, tests, pattern):
    return tests


def __getattr__(name):
    if name not in _LAZY_EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

    module_name, attribute_name = _LAZY_EXPORTS[name]
    module = importlib.import_module(module_name, __name__)
    attribute = getattr(module, attribute_name)
    setattr(sys.modules[__name__], name, attribute)
    return attribute


class UDPMulticastIPv6(socketserver.UnixDatagramServer):
    """
        modify server_bind to work with multicast
        add DHCPv6 multicast group ff02::1:2
    """
    def server_bind(self):
        """
            multicast & python: http://code.activestate.com/recipes/442490/
        """
        from .config import cfg
        from .globals import IF_NAME, IF_NUMBER

        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # multicast parameters
        # hop is one because it is all about the same subnet
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 1)

        for i in cfg.INTERFACE:
            IF_NAME[i] = socket.if_nametoindex(i)
            IF_NUMBER[IF_NAME[i]] = i
            if_number = struct.pack('I', IF_NAME[i])
            #mgroup = socket.inet_pton(socket.AF_INET6, cfg.MCAST) + if_number
            # no need vor variable.... the DHCPv6 multicast address is predefined
            mgroup = socket.inet_pton(socket.AF_INET6, 'ff02::1:2') + if_number

            # join multicast group - should work definitively if not ignoring interface at startup
            if cfg.IGNORE_INTERFACE:
                try:
                    self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mgroup)
                except Exception as err:
                    print(err)
            else:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mgroup)

        # bind socket to server address
        self.socket.bind(self.server_address)

        # attempt to avoid blocking
        self.socket.setblocking(False)

        # some more requests?
        self.request_queue_size = 100
