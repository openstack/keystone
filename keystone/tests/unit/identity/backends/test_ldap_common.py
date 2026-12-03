# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

import os
import tempfile
from unittest import mock
import uuid

import fixtures
import ldap.dn
from oslo_config import fixture as config_fixture

from keystone.common import driver_hints
from keystone.common import provider_api
import keystone.conf
from keystone import exception as ks_exception
from keystone.identity.backends.ldap import common as common_ldap
from keystone.identity.backends.ldap import core as ldap_core
from keystone.tests import unit
from keystone.tests.unit import default_fixtures
from keystone.tests.unit import fakeldap
from keystone.tests.unit.ksfixtures import database
from keystone.tests.unit.ksfixtures import ldapdb

CONF = keystone.conf.CONF
PROVIDERS = provider_api.ProviderAPIs


class DnCompareTest(unit.BaseTestCase):
    """Test for the DN comparison functions in keystone.common.ldap.core."""

    def test_prep(self):
        # prep_case_insensitive returns the string with spaces at the front and
        # end if it's already lowercase and no insignificant characters.
        value = 'lowercase value'
        self.assertEqual(value, common_ldap.prep_case_insensitive(value))

    def test_prep_lowercase(self):
        # prep_case_insensitive returns the string with spaces at the front and
        # end and lowercases the value.
        value = 'UPPERCASE VALUE'
        exp_value = value.lower()
        self.assertEqual(exp_value, common_ldap.prep_case_insensitive(value))

    def test_prep_insignificant(self):
        # prep_case_insensitive remove insignificant spaces.
        value = 'before   after'
        exp_value = 'before after'
        self.assertEqual(exp_value, common_ldap.prep_case_insensitive(value))

    def test_prep_insignificant_pre_post(self):
        # prep_case_insensitive remove insignificant spaces.
        value = '   value   '
        exp_value = 'value'
        self.assertEqual(exp_value, common_ldap.prep_case_insensitive(value))

    def test_ava_equal_same(self):
        # is_ava_value_equal returns True if the two values are the same.
        value = 'val1'
        self.assertTrue(common_ldap.is_ava_value_equal('cn', value, value))

    def test_ava_equal_complex(self):
        # is_ava_value_equal returns True if the two values are the same using
        # a value that's got different capitalization and insignificant chars.
        val1 = 'before   after'
        val2 = '  BEFORE  afTer '
        self.assertTrue(common_ldap.is_ava_value_equal('cn', val1, val2))

    def test_ava_different(self):
        # is_ava_value_equal returns False if the values aren't the same.
        self.assertFalse(common_ldap.is_ava_value_equal('cn', 'val1', 'val2'))

    def test_rdn_same(self):
        # is_rdn_equal returns True if the two values are the same.
        rdn = ldap.dn.str2dn('cn=val1')[0]
        self.assertTrue(common_ldap.is_rdn_equal(rdn, rdn))

    def test_rdn_diff_length(self):
        # is_rdn_equal returns False if the RDNs have a different number of
        # AVAs.
        rdn1 = ldap.dn.str2dn('cn=cn1')[0]
        rdn2 = ldap.dn.str2dn('cn=cn1+ou=ou1')[0]
        self.assertFalse(common_ldap.is_rdn_equal(rdn1, rdn2))

    def test_rdn_multi_ava_same_order(self):
        # is_rdn_equal returns True if the RDNs have the same number of AVAs
        # and the values are the same.
        rdn1 = ldap.dn.str2dn('cn=cn1+ou=ou1')[0]
        rdn2 = ldap.dn.str2dn('cn=CN1+ou=OU1')[0]
        self.assertTrue(common_ldap.is_rdn_equal(rdn1, rdn2))

    def test_rdn_multi_ava_diff_order(self):
        # is_rdn_equal returns True if the RDNs have the same number of AVAs
        # and the values are the same, even if in a different order
        rdn1 = ldap.dn.str2dn('cn=cn1+ou=ou1')[0]
        rdn2 = ldap.dn.str2dn('ou=OU1+cn=CN1')[0]
        self.assertTrue(common_ldap.is_rdn_equal(rdn1, rdn2))

    def test_rdn_multi_ava_diff_type(self):
        # is_rdn_equal returns False if the RDNs have the same number of AVAs
        # and the attribute types are different.
        rdn1 = ldap.dn.str2dn('cn=cn1+ou=ou1')[0]
        rdn2 = ldap.dn.str2dn('cn=cn1+sn=sn1')[0]
        self.assertFalse(common_ldap.is_rdn_equal(rdn1, rdn2))

    def test_rdn_attr_type_case_diff(self):
        # is_rdn_equal returns True for same RDNs even when attr type case is
        # different.
        rdn1 = ldap.dn.str2dn('cn=cn1')[0]
        rdn2 = ldap.dn.str2dn('CN=cn1')[0]
        self.assertTrue(common_ldap.is_rdn_equal(rdn1, rdn2))

    def test_rdn_attr_type_alias(self):
        # is_rdn_equal returns False for same RDNs even when attr type alias is
        # used. Note that this is a limitation since an LDAP server should
        # consider them equal.
        rdn1 = ldap.dn.str2dn('cn=cn1')[0]
        rdn2 = ldap.dn.str2dn('2.5.4.3=cn1')[0]
        self.assertFalse(common_ldap.is_rdn_equal(rdn1, rdn2))

    def test_dn_same(self):
        # is_dn_equal returns True if the DNs are the same.
        dn = 'cn=Babs Jansen,ou=OpenStack'
        self.assertTrue(common_ldap.is_dn_equal(dn, dn))

    def test_dn_equal_unicode(self):
        # is_dn_equal can accept unicode
        dn = 'cn=fäké,ou=OpenStack'
        self.assertTrue(common_ldap.is_dn_equal(dn, dn))

    def test_dn_diff_length(self):
        # is_dn_equal returns False if the DNs don't have the same number of
        # RDNs
        dn1 = 'cn=Babs Jansen,ou=OpenStack'
        dn2 = 'cn=Babs Jansen,ou=OpenStack,dc=example.com'
        self.assertFalse(common_ldap.is_dn_equal(dn1, dn2))

    def test_dn_equal_rdns(self):
        # is_dn_equal returns True if the DNs have the same number of RDNs
        # and each RDN is the same.
        dn1 = 'cn=Babs Jansen,ou=OpenStack+cn=OpenSource'
        dn2 = 'CN=Babs Jansen,cn=OpenSource+ou=OpenStack'
        self.assertTrue(common_ldap.is_dn_equal(dn1, dn2))

    def test_dn_parsed_dns(self):
        # is_dn_equal can also accept parsed DNs.
        dn_str1 = ldap.dn.str2dn('cn=Babs Jansen,ou=OpenStack+cn=OpenSource')
        dn_str2 = ldap.dn.str2dn('CN=Babs Jansen,cn=OpenSource+ou=OpenStack')
        self.assertTrue(common_ldap.is_dn_equal(dn_str1, dn_str2))

    def test_startswith_under_child(self):
        # dn_startswith returns True if descendant_dn is a child of dn.
        child = 'cn=Babs Jansen,ou=OpenStack'
        parent = 'ou=OpenStack'
        self.assertTrue(common_ldap.dn_startswith(child, parent))

    def test_startswith_parent(self):
        # dn_startswith returns False if descendant_dn is a parent of dn.
        child = 'cn=Babs Jansen,ou=OpenStack'
        parent = 'ou=OpenStack'
        self.assertFalse(common_ldap.dn_startswith(parent, child))

    def test_startswith_same(self):
        # dn_startswith returns False if DNs are the same.
        dn = 'cn=Babs Jansen,ou=OpenStack'
        self.assertFalse(common_ldap.dn_startswith(dn, dn))

    def test_startswith_not_parent(self):
        # dn_startswith returns False if descendant_dn is not under the dn
        child = 'cn=Babs Jansen,ou=OpenStack'
        parent = 'dc=example.com'
        self.assertFalse(common_ldap.dn_startswith(child, parent))

    def test_startswith_descendant(self):
        # dn_startswith returns True if descendant_dn is a descendant of dn.
        descendant = 'cn=Babs Jansen,ou=Keystone,ou=OpenStack,dc=example.com'
        dn = 'ou=OpenStack,dc=example.com'
        self.assertTrue(common_ldap.dn_startswith(descendant, dn))

        descendant = 'uid=12345,ou=Users,dc=example,dc=com'
        dn = 'ou=Users,dc=example,dc=com'
        self.assertTrue(common_ldap.dn_startswith(descendant, dn))

    def test_startswith_parsed_dns(self):
        # dn_startswith also accepts parsed DNs.
        descendant = ldap.dn.str2dn('cn=Babs Jansen,ou=OpenStack')
        dn = ldap.dn.str2dn('ou=OpenStack')
        self.assertTrue(common_ldap.dn_startswith(descendant, dn))

    def test_startswith_unicode(self):
        # dn_startswith accepts unicode.
        child = 'cn=fäké,ou=OpenStäck'
        parent = 'ou=OpenStäck'
        self.assertTrue(common_ldap.dn_startswith(child, parent))


class LDAPDeleteTreeTest(unit.TestCase):
    def setUp(self):
        super().setUp()

        self.useFixture(
            ldapdb.LDAPDatabase(dbclass=fakeldap.FakeLdapNoSubtreeDelete)
        )
        self.useFixture(database.Database())

        self.load_backends()
        self.load_fixtures(default_fixtures)

    def config_overrides(self):
        super().config_overrides()
        self.config_fixture.config(group='identity', driver='ldap')

    def config_files(self):
        config_files = super().config_files()
        config_files.append(unit.dirs.tests_conf('backend_ldap.conf'))
        return config_files


class MultiURLTests(unit.TestCase):
    """Test for setting multiple LDAP URLs."""

    @mock.patch.object(common_ldap.KeystoneLDAPHandler, 'simple_bind_s')
    def test_multiple_urls_with_comma_no_conn_pool(self, mock_ldap_bind):
        urls = 'ldap://localhost,ldap://backup.localhost'
        self.config_fixture.config(group='ldap', url=urls, use_pool=False)
        base_ldap = common_ldap.BaseLdap(CONF)
        ldap_connection = base_ldap.get_connection()
        self.assertEqual(urls, ldap_connection.conn.conn._uri)

    @mock.patch.object(common_ldap.KeystoneLDAPHandler, 'simple_bind_s')
    def test_multiple_urls_with_comma_with_conn_pool(self, mock_ldap_bind):
        urls = 'ldap://localhost,ldap://backup.localhost'
        self.config_fixture.config(group='ldap', url=urls, use_pool=True)
        base_ldap = common_ldap.BaseLdap(CONF)
        ldap_connection = base_ldap.get_connection()
        self.assertEqual(urls, ldap_connection.conn.conn_pool.uri)

    @mock.patch.object(common_ldap.KeystoneLDAPHandler, 'simple_bind_s')
    def test_multiple_urls_with_comma_randomized(self, mock_ldap_bind):
        urls = (
            'ldap://localhost1,ldap://localhost2,'
            'ldap://localhost3,ldap://localhost4,'
            'ldap://localhost5,ldap://localhost6,'
            'ldap://localhost7,ldap://localhost8,'
            'ldap://localhost9,ldap://localhost0'
        )
        self.config_fixture.config(group='ldap', url=urls, randomize_urls=True)
        base_ldap = common_ldap.BaseLdap(CONF)
        ldap_connection = base_ldap.get_connection()

        # Sanity check
        self.assertEqual(len(urls.split(',')), 10)

        # Check that the list is split into the same number of URIs
        self.assertEqual(
            len(urls.split(',')),
            len(ldap_connection.conn.conn_pool.uri.split(',')),
        )

        # Check that the list is randomized
        self.assertNotEqual(
            urls.split(','), ldap_connection.conn.conn_pool.uri.split(',')
        )

        # Check that the list contains the same URIs
        self.assertEqual(
            set(urls.split(',')),
            set(ldap_connection.conn.conn_pool.uri.split(',')),
        )


class LDAPConnectionTimeoutTest(unit.TestCase):
    """Test for Network Connection timeout on LDAP URL connection."""

    @mock.patch.object(common_ldap.KeystoneLDAPHandler, 'simple_bind_s')
    def test_connectivity_timeout_no_conn_pool(self, mock_ldap_bind):
        url = 'ldap://localhost'
        conn_timeout = 1  # 1 second
        self.config_fixture.config(
            group='ldap',
            url=url,
            connection_timeout=conn_timeout,
            use_pool=False,
        )
        base_ldap = common_ldap.BaseLdap(CONF)
        ldap_connection = base_ldap.get_connection()
        self.assertIsInstance(
            ldap_connection.conn, common_ldap.PythonLDAPHandler
        )

        # Ensure that the Network Timeout option is set.
        # Also ensure that the URL is set.
        #
        # We will not verify if an LDAP bind returns the timeout
        # exception as that would fall under the realm of
        # integration testing. If the LDAP option is set properly,
        # and we get back a valid connection URI then that should
        # suffice for this unit test.
        self.assertEqual(
            conn_timeout, ldap.get_option(ldap.OPT_NETWORK_TIMEOUT)
        )
        self.assertEqual(url, ldap_connection.conn.conn._uri)

    @mock.patch.object(common_ldap.KeystoneLDAPHandler, 'simple_bind_s')
    def test_connectivity_timeout_with_conn_pool(self, mock_ldap_bind):
        url = 'ldap://localhost'
        conn_timeout = 1  # 1 second
        self.config_fixture.config(
            group='ldap',
            url=url,
            pool_connection_timeout=conn_timeout,
            use_pool=True,
            pool_retry_max=1,
        )
        base_ldap = common_ldap.BaseLdap(CONF)
        ldap_connection = base_ldap.get_connection()
        self.assertIsInstance(
            ldap_connection.conn, common_ldap.PooledLDAPHandler
        )

        # Ensure that the Network Timeout option is set.
        # Also ensure that the URL is set.
        #
        # We will not verify if an LDAP bind returns the timeout
        # exception as that would fall under the realm of
        # integration testing. If the LDAP option is set properly,
        # and we get back a valid connection URI then that should
        # suffice for this unit test.
        self.assertEqual(
            conn_timeout, ldap.get_option(ldap.OPT_NETWORK_TIMEOUT)
        )
        self.assertEqual(url, ldap_connection.conn.conn_pool.uri)


class SslTlsTest(unit.BaseTestCase):
    """Test for the SSL/TLS functionality in keystone.common.ldap.core."""

    def setUp(self):
        super().setUp()
        self.config_fixture = self.useFixture(config_fixture.Config(CONF))

    @mock.patch.object(common_ldap.KeystoneLDAPHandler, 'simple_bind_s')
    @mock.patch.object(ldap.ldapobject.LDAPObject, 'start_tls_s')
    def _init_ldap_connection(self, config, mock_ldap_one, mock_ldap_two):
        # Attempt to connect to initialize python-ldap.
        base_ldap = common_ldap.BaseLdap(config)
        base_ldap.get_connection()

    def test_certfile_trust_tls(self):
        # We need this to actually exist, so we create a tempfile.
        (handle, certfile) = tempfile.mkstemp()
        self.addCleanup(os.unlink, certfile)
        self.addCleanup(os.close, handle)
        self.config_fixture.config(
            group='ldap',
            url='ldap://localhost',
            use_tls=True,
            tls_cacertfile=certfile,
        )

        self._init_ldap_connection(CONF)

        # Ensure the cert trust option is set.
        self.assertEqual(certfile, ldap.get_option(ldap.OPT_X_TLS_CACERTFILE))

    def test_certdir_trust_tls(self):
        # We need this to actually exist, so we create a tempdir.
        certdir = self.useFixture(fixtures.TempDir()).path
        self.config_fixture.config(
            group='ldap',
            url='ldap://localhost',
            use_tls=True,
            tls_cacertdir=certdir,
        )

        self._init_ldap_connection(CONF)

        # Ensure the cert trust option is set.
        self.assertEqual(certdir, ldap.get_option(ldap.OPT_X_TLS_CACERTDIR))

    def test_certfile_trust_ldaps(self):
        # We need this to actually exist, so we create a tempfile.
        (handle, certfile) = tempfile.mkstemp()
        self.addCleanup(os.unlink, certfile)
        self.addCleanup(os.close, handle)
        self.config_fixture.config(
            group='ldap',
            url='ldaps://localhost',
            use_tls=False,
            tls_cacertfile=certfile,
        )

        self._init_ldap_connection(CONF)

        # Ensure the cert trust option is set.
        self.assertEqual(certfile, ldap.get_option(ldap.OPT_X_TLS_CACERTFILE))

    def test_certdir_trust_ldaps(self):
        # We need this to actually exist, so we create a tempdir.
        certdir = self.useFixture(fixtures.TempDir()).path
        self.config_fixture.config(
            group='ldap',
            url='ldaps://localhost',
            use_tls=False,
            tls_cacertdir=certdir,
        )

        self._init_ldap_connection(CONF)

        # Ensure the cert trust option is set.
        self.assertEqual(certdir, ldap.get_option(ldap.OPT_X_TLS_CACERTDIR))


class LDAPPagedResultsTest(unit.TestCase):
    """Test the paged results functionality in keystone.common.ldap.core."""

    def setUp(self):
        super().setUp()

        self.useFixture(ldapdb.LDAPDatabase())
        self.useFixture(database.Database())

        self.load_backends()
        self.load_fixtures(default_fixtures)

    def config_overrides(self):
        super().config_overrides()
        self.config_fixture.config(group='identity', driver='ldap')

    def config_files(self):
        config_files = super().config_files()
        config_files.append(unit.dirs.tests_conf('backend_ldap.conf'))
        return config_files

    @mock.patch.object(fakeldap.FakeLdap, 'search_ext')
    @mock.patch.object(fakeldap.FakeLdap, 'result3')
    def test_paged_results_control_api(self, mock_result3, mock_search_ext):
        mock_result3.return_value = ('', [], 1, [])

        self.config_fixture.config(group='ldap', page_size=1)

        conn = PROVIDERS.identity_api.user.get_connection()
        conn._paged_search_s(
            'dc=example,dc=test',
            ldap.SCOPE_SUBTREE,
            'objectclass=*',
            ['mail', 'userPassword'],
        )
        # verify search_ext() args - attrlist is tricky due to ordering
        args, _ = mock_search_ext.call_args
        self.assertEqual(('dc=example,dc=test', 2, 'objectclass=*'), args[0:3])
        attrlist = sorted([attr for attr in args[3] if attr])
        self.assertEqual(['mail', 'userPassword'], attrlist)

    @mock.patch.object(fakeldap.FakeLdap, 'search_ext')
    @mock.patch.object(fakeldap.FakeLdap, 'result3')
    def test_paged_search_handles_none_from_result3(
        self, mock_result3, mock_search_ext
    ):
        """Verify _paged_search_s tolerates None rdata/serverctrls.

        The python-ldap result3 docs do not exclude None as a possible value
        for rdata or serverctrls.  The implementation must not crash on either.
        """
        mock_result3.return_value = ('', None, 1, None)

        self.config_fixture.config(group='ldap', page_size=1)

        conn = PROVIDERS.identity_api.user.get_connection()
        result = conn._paged_search_s(
            'dc=example,dc=test', ldap.SCOPE_SUBTREE, 'objectclass=*'
        )
        self.assertEqual([], result)

    def test_list_users_returns_all_pages(self):
        """Verify that list_users returns entries beyond a single page.

        When the LDAP server enforces a page size limit (e.g. AD MaxPageSize),
        _paged_search_s must loop through pages using the cookie and accumulate
        all results.  This test uses page_size=2 with more users than that to
        ensure all pages are fetched.
        """
        # Create extra users so total > page_size
        extra_users = []
        for _ in range(5):
            user = unit.new_user_ref(domain_id=CONF.identity.default_domain_id)
            user = PROVIDERS.identity_api.create_user(user)
            extra_users.append(user)

        # page_size=2 forces multiple LDAP pages to be fetched.
        self.config_fixture.config(group='ldap', page_size=2)
        PROVIDERS.identity_api.user.page_size = 2

        with mock.patch.object(
            common_ldap.KeystoneLDAPHandler,
            '_paged_search_s',
            autospec=True,
            side_effect=common_ldap.KeystoneLDAPHandler._paged_search_s,
        ) as spy:
            users = PROVIDERS.identity_api.list_users()
            self.assertTrue(
                spy.called,
                '_paged_search_s was not called; pagination may be bypassed',
            )

        # All default fixture users plus the extra ones must be present
        expected_count = len(default_fixtures.USERS) + len(extra_users)
        self.assertEqual(expected_count, len(users))

        extra_ids = {u['id'] for u in extra_users}
        returned_ids = {u['id'] for u in users}
        self.assertTrue(extra_ids.issubset(returned_ids))

    def test_search_s_sizelimit_stops_pagination(self):
        """Verify search_s stops fetching pages once sizelimit is reached.

        When page_size is set and sizelimit is passed, _paged_search_s must
        stop accumulating results after sizelimit entries even if the server
        has more pages available.
        """
        for _ in range(5):
            user = unit.new_user_ref(domain_id=CONF.identity.default_domain_id)
            PROVIDERS.identity_api.create_user(user)

        sizelimit = 3
        self.config_fixture.config(group='ldap', page_size=2)
        PROVIDERS.identity_api.user.page_size = 2

        user_api = PROVIDERS.identity_api.user
        query = (
            f'(&(objectClass={user_api.object_class})({user_api.id_attr}=*))'
        )
        conn = PROVIDERS.identity_api.user.get_connection()
        res = conn.search_s(
            user_api.tree_dn, user_api.LDAP_SCOPE, query, sizelimit=sizelimit
        )
        self.assertEqual(sizelimit, len(res))

    def test_paged_search_abandons_cursor_on_sizelimit(self):
        """Verify RFC 2696 cursor abandonment when sizelimit is reached.

        When _paged_search_s stops early because sizelimit is reached while
        the server still has more pages (non-empty cookie), it must send a
        final search_ext with size=0 and the current cookie to release the
        server-side cursor.  Without this the server holds the cursor open
        until timeout, which can exhaust the concurrent-cursor limit under
        connection pooling.
        """
        for _ in range(6):
            user = unit.new_user_ref(domain_id=CONF.identity.default_domain_id)
            PROVIDERS.identity_api.create_user(user)

        sizelimit = 3
        self.config_fixture.config(group='ldap', page_size=2)
        PROVIDERS.identity_api.user.page_size = 2

        user_api = PROVIDERS.identity_api.user
        query = (
            f'(&(objectClass={user_api.object_class})({user_api.id_attr}=*))'
        )

        original_search_ext = fakeldap.FakeLdap.search_ext
        search_ext_calls = []

        def capturing_search_ext(
            self_conn,
            base,
            scope,
            filterstr,
            attrlist=None,
            attrsonly=0,
            serverctrls=None,
            **kwargs,
        ):
            search_ext_calls.append(serverctrls)
            return original_search_ext(
                self_conn,
                base,
                scope,
                filterstr,
                attrlist,
                attrsonly,
                serverctrls,
                **kwargs,
            )

        with mock.patch.object(
            fakeldap.FakeLdap, 'search_ext', capturing_search_ext
        ):
            conn = PROVIDERS.identity_api.user.get_connection()
            conn.page_size = 2
            res = conn._paged_search_s(
                user_api.tree_dn,
                user_api.LDAP_SCOPE,
                query,
                sizelimit=sizelimit,
            )

        self.assertEqual(sizelimit, len(res))

        # At least one search_ext call must be the RFC 2696 abandonment:
        # a SimplePagedResultsControl with size=0.
        abandon_calls = [
            ctrls
            for ctrls in search_ext_calls
            if ctrls and any(getattr(c, 'size', None) == 0 for c in ctrls)
        ]
        self.assertTrue(
            abandon_calls,
            'Expected a search_ext with size=0 to abandon the server cursor',
        )

    def test_paged_search_no_abandon_when_last_page(self):
        """No RFC 2696 abandonment when sizelimit aligns with a page boundary.

        If the server returns an empty cookie alongside the last batch of
        results (no more data), there is no open cursor to abandon.
        """
        # Create exactly page_size users so pagination exhausts in one page.
        for _ in range(2):
            user = unit.new_user_ref(domain_id=CONF.identity.default_domain_id)
            PROVIDERS.identity_api.create_user(user)

        total_users = len(default_fixtures.USERS) + 2
        sizelimit = total_users
        self.config_fixture.config(group='ldap', page_size=total_users)
        PROVIDERS.identity_api.user.page_size = total_users

        user_api = PROVIDERS.identity_api.user
        query = (
            f'(&(objectClass={user_api.object_class})({user_api.id_attr}=*))'
        )

        original_search_ext = fakeldap.FakeLdap.search_ext
        search_ext_calls = []

        def capturing_search_ext(
            self_conn,
            base,
            scope,
            filterstr,
            attrlist=None,
            attrsonly=0,
            serverctrls=None,
            **kwargs,
        ):
            search_ext_calls.append(serverctrls)
            return original_search_ext(
                self_conn,
                base,
                scope,
                filterstr,
                attrlist,
                attrsonly,
                serverctrls,
                **kwargs,
            )

        with mock.patch.object(
            fakeldap.FakeLdap, 'search_ext', capturing_search_ext
        ):
            conn = PROVIDERS.identity_api.user.get_connection()
            conn.page_size = total_users
            res = conn._paged_search_s(
                user_api.tree_dn,
                user_api.LDAP_SCOPE,
                query,
                sizelimit=sizelimit,
            )

        self.assertEqual(sizelimit, len(res))

        # No call with size=0 — the cookie was empty so there was nothing
        # to abandon.
        abandon_calls = [
            ctrls
            for ctrls in search_ext_calls
            if ctrls and any(getattr(c, 'size', None) == 0 for c in ctrls)
        ]
        self.assertFalse(
            abandon_calls,
            'Unexpected size=0 search_ext when no cursor was open',
        )

    def test_list_users_with_page_size_and_limit(self):
        """Verify list_users truncates correctly when paging with a limit.

        This covers the path where both conn.page_size and hints.limit are set,
        e.g. page_size=1000 and list_limit=1500 against AD with MaxPageSize.
        """
        for _ in range(10):
            user = unit.new_user_ref(domain_id=CONF.identity.default_domain_id)
            PROVIDERS.identity_api.create_user(user)

        list_limit = len(default_fixtures.USERS) + 2
        self.config_fixture.config(group='ldap', page_size=2)
        PROVIDERS.identity_api.user.page_size = 2

        hints = driver_hints.Hints()
        hints.set_limit(list_limit)

        with mock.patch.object(
            common_ldap.KeystoneLDAPHandler,
            '_paged_search_s',
            autospec=True,
            side_effect=common_ldap.KeystoneLDAPHandler._paged_search_s,
        ) as spy:
            users = PROVIDERS.identity_api.list_users(hints=hints)
            self.assertTrue(
                spy.called,
                '_paged_search_s was not called; pagination may be bypassed',
            )

        self.assertLessEqual(len(users), list_limit)

    def test_marker_ignored_for_ldap_domain(self):
        """LDAP backends do not support marker pagination; markers are ignored.

        LDAP has no native keyset pagination and the server-side paging cookie
        cannot survive across stateless HTTP requests.  Client-side emulation
        would require a full directory scan on every page request, which is
        unacceptable at scale.  The correct behaviour is to ignore the marker
        and return results from the beginning of the list, capped by
        list_limit.  This test pins that behaviour so future developers do not
        mistake it for a bug and attempt to "fix" it with an O(N) full fetch.
        """
        hints = driver_hints.Hints()
        hints.set_marker(uuid.uuid4().hex)
        users = PROVIDERS.identity_api.list_users(hints=hints)
        self.assertEqual(len(default_fixtures.USERS), len(users))


class CommonLdapTestCase(unit.BaseTestCase):
    """These test cases call functions in keystone.common.ldap."""

    def test_binary_attribute_values(self):
        result = [
            (
                'cn=junk,dc=example,dc=com',
                {
                    'cn': ['junk'],
                    'sn': [uuid.uuid4().hex],
                    'mail': [uuid.uuid4().hex],
                    'binary_attr': [b'\x00\xff\x00\xff'],
                },
            )
        ]
        py_result = common_ldap.convert_ldap_result(result)
        # The attribute containing the binary value should
        # not be present in the converted result.
        self.assertNotIn('binary_attr', py_result[0][1])

    def test_utf8_conversion(self):
        value_unicode = 'fäké1'
        value_utf8 = value_unicode.encode('utf-8')

        result_utf8 = common_ldap.utf8_encode(value_unicode)
        self.assertEqual(value_utf8, result_utf8)

        result_utf8 = common_ldap.utf8_encode(value_utf8)
        self.assertEqual(value_utf8, result_utf8)

        result_unicode = common_ldap.utf8_decode(value_utf8)
        self.assertEqual(value_unicode, result_unicode)

        result_unicode = common_ldap.utf8_decode(value_unicode)
        self.assertEqual(value_unicode, result_unicode)

        self.assertRaises(TypeError, common_ldap.utf8_encode, 100)

        result_unicode = common_ldap.utf8_decode(100)
        self.assertEqual('100', result_unicode)

    def test_user_id_begins_with_0(self):
        user_id = '0123456'
        result = [
            (
                'cn=dummy,dc=example,dc=com',
                {'user_id': [user_id], 'enabled': ['TRUE']},
            )
        ]
        py_result = common_ldap.convert_ldap_result(result)
        # The user id should be 0123456, and the enabled
        # flag should be True
        self.assertIs(True, py_result[0][1]['enabled'][0])
        self.assertEqual(user_id, py_result[0][1]['user_id'][0])

    def test_user_id_begins_with_0_and_enabled_bit_mask(self):
        user_id = '0123456'
        bitmask = '225'
        expected_bitmask = 225
        result = [
            (
                'cn=dummy,dc=example,dc=com',
                {'user_id': [user_id], 'enabled': [bitmask]},
            )
        ]
        py_result = common_ldap.convert_ldap_result(result)
        # The user id should be 0123456, and the enabled
        # flag should be 225
        self.assertEqual(expected_bitmask, py_result[0][1]['enabled'][0])
        self.assertEqual(user_id, py_result[0][1]['user_id'][0])

    def test_user_id_and_bitmask_begins_with_0(self):
        user_id = '0123456'
        bitmask = '0225'
        expected_bitmask = 225
        result = [
            (
                'cn=dummy,dc=example,dc=com',
                {'user_id': [user_id], 'enabled': [bitmask]},
            )
        ]
        py_result = common_ldap.convert_ldap_result(result)
        # The user id should be 0123456, and the enabled
        # flag should be 225, the 0 is dropped.
        self.assertEqual(expected_bitmask, py_result[0][1]['enabled'][0])
        self.assertEqual(user_id, py_result[0][1]['user_id'][0])

    def test_user_id_and_user_name_with_boolean_string(self):
        boolean_strings = [
            'TRUE',
            'FALSE',
            'true',
            'false',
            'True',
            'False',
            'TrUe',
            'FaLse',
        ]
        for user_name in boolean_strings:
            user_id = uuid.uuid4().hex
            result = [
                (
                    'cn=dummy,dc=example,dc=com',
                    {'user_id': [user_id], 'user_name': [user_name]},
                )
            ]
            py_result = common_ldap.convert_ldap_result(result)
            # The user name should still be a string value.
            self.assertEqual(user_name, py_result[0][1]['user_name'][0])

    def test_user_id_attribute_is_uuid_in_byte_form(self):
        results = [
            (
                'cn=alice,dc=example,dc=com',
                {
                    'cn': [b'cn=alice'],
                    'objectGUID': [
                        b'\xdd\xd8Rt\xee]bA\x8e(\xe39\x0b\xe1\xf8\xe8'
                    ],
                    'email': [uuid.uuid4().hex],
                    'sn': [uuid.uuid4().hex],
                },
            )
        ]
        py_result = common_ldap.convert_ldap_result(results)
        exp_object_guid = '7452d8dd-5dee-4162-8e28-e3390be1f8e8'
        self.assertEqual(exp_object_guid, py_result[0][1]['objectGUID'][0])

    def test_object_guid_that_is_valid_utf8_is_converted(self):
        # Some GUIDs happen to be valid UTF-8. They must still be converted
        # to a GUID string and not be decoded as text.
        raw = b'0123456789abcdef'
        results = [
            (
                'cn=alice,dc=example,dc=com',
                {'objectGUID': [raw], 'description': [raw]},
            )
        ]
        py_result = common_ldap.convert_ldap_result(results)
        self.assertEqual(
            str(uuid.UUID(bytes_le=raw)), py_result[0][1]['objectGUID'][0]
        )
        # Other attributes with the same value are still decoded as text.
        self.assertEqual('0123456789abcdef', py_result[0][1]['description'][0])

    def test_object_guid_attribute_name_is_case_insensitive(self):
        guid = uuid.uuid4()
        results = [
            ('cn=alice,dc=example,dc=com', {'objectguid': [guid.bytes_le]})
        ]
        py_result = common_ldap.convert_ldap_result(results)
        self.assertEqual(str(guid), py_result[0][1]['objectguid'][0])

    def test_object_guid_with_invalid_length_is_ignored(self):
        results = [
            (
                'cn=alice,dc=example,dc=com',
                {'objectGUID': [b'\xff\x00\xff'], 'cn': ['alice']},
            )
        ]
        py_result = common_ldap.convert_ldap_result(results)
        # The value can neither be converted to a GUID nor decoded as text,
        # so it is dropped instead of failing the whole request.
        self.assertNotIn('objectGUID', py_result[0][1])
        self.assertEqual('alice', py_result[0][1]['cn'][0])

    def test_object_guid_string_value_is_kept(self):
        guid = str(uuid.uuid4())
        results = [('cn=alice,dc=example,dc=com', {'objectGUID': [guid]})]
        py_result = common_ldap.convert_ldap_result(results)
        self.assertEqual(guid, py_result[0][1]['objectGUID'][0])

    def test_guid_filter_value(self):
        guid = '7452d8dd-5dee-4162-8e28-e3390be1f8e8'
        expected = r'\dd\d8\52\74\ee\5d\62\41\8e\28\e3\39\0b\e1\f8\e8'
        self.assertEqual(expected, common_ldap.guid_filter_value(guid))
        self.assertEqual(expected, common_ldap.guid_filter_value(guid.upper()))

    def test_guid_filter_value_round_trip(self):
        guid = uuid.uuid4()
        escaped = common_ldap.guid_filter_value(str(guid))
        raw = bytes.fromhex(escaped.replace('\\', ''))
        self.assertEqual(guid.bytes_le, raw)

    def test_guid_filter_value_for_invalid_guid_is_escaped(self):
        self.assertEqual(
            r'not-a-guid\2a', common_ldap.guid_filter_value('not-a-guid*')
        )


class LDAPObjectGUIDIdTest(unit.BaseTestCase):
    """Test using Active Directory's binary objectGUID as ID attribute."""

    GUID = '7452d8dd-5dee-4162-8e28-e3390be1f8e8'
    ESCAPED_GUID = r'\dd\d8\52\74\ee\5d\62\41\8e\28\e3\39\0b\e1\f8\e8'
    USER_DN = 'CN=Alice,OU=Users,DC=example,DC=com'

    def setUp(self):
        super().setUp()
        self.config_fixture = self.useFixture(config_fixture.Config(CONF))
        self.config_fixture.config(
            group='ldap',
            user_tree_dn='OU=Users,DC=example,DC=com',
            user_objectclass='user',
            user_id_attribute='objectGUID',
            user_name_attribute='sAMAccountName',
            query_scope='one',
        )
        self.user_api = ldap_core.UserApi(self.config_fixture.conf)
        get_conn = self.useFixture(
            fixtures.MockPatchObject(self.user_api, 'get_connection')
        ).mock
        self.conn = get_conn.return_value.__enter__.return_value

    def _search_filter(self):
        self.assertEqual(1, self.conn.search_s.call_count)
        return self.conn.search_s.call_args[0][2]

    def test_id_filter_value(self):
        self.assertEqual(
            self.ESCAPED_GUID, self.user_api._id_filter_value(self.GUID)
        )

    def test_id_filter_value_for_regular_id_attribute(self):
        self.user_api.id_attr = 'cn'
        self.assertEqual(self.GUID, self.user_api._id_filter_value(self.GUID))
        self.assertEqual(r'a\2ab', self.user_api._id_filter_value('a*b'))

    def test_id_to_dn_searches_for_guid_with_one_level_scope(self):
        self.conn.search_s.return_value = [(self.USER_DN, {})]

        self.assertEqual(self.USER_DN, self.user_api._id_to_dn(self.GUID))
        self.assertEqual(
            f'(&(objectGUID={self.ESCAPED_GUID})(objectclass=user))',
            self._search_filter(),
        )

    def test_id_to_dn_with_one_level_scope_for_regular_id_attribute(self):
        self.user_api.id_attr = 'cn'

        self.assertEqual(
            'cn=alice,OU=Users,DC=example,DC=com',
            self.user_api._id_to_dn('alice'),
        )
        self.conn.search_s.assert_not_called()

    def test_get_uses_binary_guid_filter(self):
        self.conn.search_s.return_value = [
            (
                self.USER_DN,
                {'objectGUID': [self.GUID], 'sAMAccountName': ['alice']},
            )
        ]

        user = self.user_api.get(self.GUID)

        self.assertEqual(self.GUID, user['id'])
        self.assertEqual('alice', user['name'])
        self.assertIn(
            f'(objectGUID={self.ESCAPED_GUID})', self._search_filter()
        )


class LDAPFilterQueryCompositionTest(unit.BaseTestCase):
    """These test cases test LDAP filter generation."""

    def setUp(self):
        super().setUp()
        self.config_fixture = self.useFixture(config_fixture.Config(CONF))

        self.base_ldap = common_ldap.BaseLdap(self.config_fixture.conf)

        # The tests need an attribute mapping to use.
        self.attribute_name = uuid.uuid4().hex
        self.filter_attribute_name = uuid.uuid4().hex
        self.base_ldap.attribute_mapping = {
            self.attribute_name: self.filter_attribute_name
        }

    def test_return_query_with_no_hints(self):
        hints = driver_hints.Hints()
        # NOTE: doesn't have to be a real query, we just need to make sure the
        # same string is returned if there are no hints.
        query = uuid.uuid4().hex
        self.assertEqual(
            query, self.base_ldap.filter_query(hints=hints, query=query)
        )

        # make sure the default query is an empty string
        self.assertEqual('', self.base_ldap.filter_query(hints=hints))

    def test_filter_with_empty_query_and_hints_set(self):
        hints = driver_hints.Hints()
        username = uuid.uuid4().hex
        hints.add_filter(
            name=self.attribute_name,
            value=username,
            comparator='equals',
            case_sensitive=False,
        )
        expected_ldap_filter = f'(&({self.filter_attribute_name}={username}))'
        self.assertEqual(
            expected_ldap_filter, self.base_ldap.filter_query(hints=hints)
        )

    def test_filter_with_both_query_and_hints_set(self):
        hints = driver_hints.Hints()
        # NOTE: doesn't have to be a real query, we just need to make sure the
        # filter string is concatenated correctly
        query = uuid.uuid4().hex
        username = uuid.uuid4().hex
        expected_result = (
            f'(&{query}({self.filter_attribute_name}={username}))'
        )
        hints.add_filter(self.attribute_name, username)
        self.assertEqual(
            expected_result,
            self.base_ldap.filter_query(hints=hints, query=query),
        )

    def test_filter_with_hints_and_query_is_none(self):
        hints = driver_hints.Hints()
        username = uuid.uuid4().hex
        hints.add_filter(
            name=self.attribute_name,
            value=username,
            comparator='equals',
            case_sensitive=False,
        )
        expected_ldap_filter = f'(&({self.filter_attribute_name}={username}))'
        self.assertEqual(
            expected_ldap_filter,
            self.base_ldap.filter_query(hints=hints, query=None),
        )


class LDAPSizeLimitTest(unit.TestCase):
    """Test the size limit exceeded handling in keystone.common.ldap.core."""

    def setUp(self):
        super().setUp()

        self.useFixture(ldapdb.LDAPDatabase())
        self.useFixture(database.Database())

        self.load_backends()
        self.load_fixtures(default_fixtures)

    def config_overrides(self):
        super().config_overrides()
        self.config_fixture.config(group='identity', driver='ldap')

    def config_files(self):
        config_files = super().config_files()
        config_files.append(unit.dirs.tests_conf('backend_ldap.conf'))
        return config_files

    @mock.patch.object(fakeldap.FakeLdap, 'search_s')
    def test_search_s_sizelimit_exceeded(self, mock_search_s):
        mock_search_s.side_effect = ldap.SIZELIMIT_EXCEEDED
        conn = PROVIDERS.identity_api.user.get_connection()
        self.assertRaises(
            ks_exception.LDAPSizeLimitExceeded,
            conn.search_s,
            'dc=example,dc=test',
            ldap.SCOPE_SUBTREE,
        )

    def test_search_s_sizelimit_enforced_without_paging(self):
        """Verify search_s trims results to sizelimit when page_size is unset.

        When page_size is 0 (disabled), sizelimit must still be honoured by
        slicing the raw result set before returning it.
        """
        for _ in range(5):
            user = unit.new_user_ref(domain_id=CONF.identity.default_domain_id)
            PROVIDERS.identity_api.create_user(user)

        sizelimit = 2
        # page_size defaults to 0 via backend_ldap.conf - no paging path taken
        user_api = PROVIDERS.identity_api.user
        query = (
            f'(&(objectClass={user_api.object_class})({user_api.id_attr}=*))'
        )
        conn = user_api.get_connection()
        res = conn.search_s(
            user_api.tree_dn, user_api.LDAP_SCOPE, query, sizelimit=sizelimit
        )
        self.assertEqual(sizelimit, len(res))
