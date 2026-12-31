# DHCPy6d DHCPv6 Daemon
#
# Copyright (C) 2009-2026 Henri Wahl <henri@dhcpy6d.de>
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

import grp
import os
import pwd
import stat
import sys
import traceback

from ..config import cfg
from .store import Store


class SQLite(Store):
    """
        file-based SQLite database, might be an option for single installations
    """
    QUERY_TABLES = "SELECT name FROM sqlite_master WHERE type='table'"

    def __init__(self, query_queue, answer_queue, storage_type='volatile'):

        Store.__init__(self, query_queue, answer_queue)
        self.connection = None

        try:
            self.db_connect(storage_type)
        except:
            traceback.print_exc(file=sys.stdout)
            sys.stdout.flush()

    def db_connect(self, storage_type='volatile'):
        """
        initialize DB connection
        """
        # Each backend instance needs its module even if another user imported it.
        import sqlite3
        self.db_module = sqlite3
        try:
            if storage_type == 'volatile':
                storage = cfg.STORE_SQLITE_VOLATILE
                # set ownership of storage file according to settings when started as root
                if os.geteuid() == 0:
                    # the folder belongs to the service account, so never follow a link here as root
                    fd = os.open(storage, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    try:
                        info = os.fstat(fd)
                        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                            raise OSError(f'{storage} is not a plain file')
                        os.fchown(fd, pwd.getpwnam(cfg.USER).pw_uid, grp.getgrnam(cfg.GROUP).gr_gid)
                    finally:
                        os.close(fd)
            if storage_type == 'config':
                storage = cfg.STORE_SQLITE_CONFIG
            self.connection = self.db_module.connect(storage, check_same_thread = False)
            self.cursor = self.connection.cursor()
            self.connected = True
        except:
            traceback.print_exc(file=sys.stdout)
            sys.stdout.flush()
            return None

    def check_storage(self):
        """Complete schema initialization and migrations before runtime writes."""
        try:
            super().check_storage()
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            self.connected = False
            raise

    def db_query(self, query):
        """
        execute query on DB
        """
        try:
            if isinstance(query, tuple):
                self.cursor.execute('BEGIN')
                for statement in query:
                    self.cursor.execute(statement)
                self.connection.commit()
                self.connected = True
                return []

            self.cursor.execute(query)
            # commit only if explicitly wanted
            if query.startswith('INSERT'):
                self.connection.commit()
            elif query.startswith('UPDATE'):
                self.connection.commit()
            elif query.startswith('DELETE'):
                self.connection.commit()
            self.connected = True
        except self.db_module.IntegrityError:
            if isinstance(query, tuple):
                self.connection.rollback()
            return 'INSERT_ERROR'
        except Exception as err:
            if isinstance(query, tuple):
                self.connection.rollback()
            # try to reestablish database connection
            print(f'Error: {str(err.args[0])}')
            print(f'Query: {query}')
            if not self.db_connect():
                return None

        result = self.cursor.fetchall()
        return result

    def query_batch(self, queries):
        """Run a group of lease writes in one SQLite transaction."""
        return self.query(tuple(queries))

    def db_query_batch(self, queries):
        """Run a group of lease writes directly in one SQLite transaction."""
        return self.db_query(tuple(queries))
