import os
import unittest

from persistguard.models import Endpoint, Organization, User
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

TEST_DATABASE_URL = os.environ.get("PERSISTGUARD_TEST_DATABASE_URL")


@unittest.skipUnless(TEST_DATABASE_URL, "Requires a migrated PostgreSQL test database")
class ModelTests(unittest.TestCase):
    def test_create_and_read_organization_user_and_endpoint(self):
        engine = create_engine(TEST_DATABASE_URL)
        self.addCleanup(engine.dispose)

        with engine.connect() as connection, connection.begin() as transaction:
            try:
                with Session(connection) as session:
                    organization = Organization(name="PersistGuard model test")
                    user = User(organization=organization, email="analyst@example.test", role="analyst")
                    endpoint = Endpoint(organization=organization, hostname="test-host", os_family="windows")
                    session.add_all([user, endpoint])
                    session.flush()
                    organization_id, user_id, endpoint_id = organization.id, user.id, endpoint.id

                with Session(connection) as session:
                    organization = session.get(Organization, organization_id)
                    user = session.get(User, user_id)
                    endpoint = session.get(Endpoint, endpoint_id)
                    self.assertEqual(organization.name, "PersistGuard model test")
                    self.assertEqual(organization.status, "active")
                    self.assertEqual(user.email, "analyst@example.test")
                    self.assertEqual(user.organization.id, organization_id)
                    self.assertEqual(endpoint.hostname, "test-host")
                    self.assertEqual(endpoint.organization.id, organization_id)
                    self.assertEqual(endpoint.status, "pending")
                    self.assertIsNone(endpoint.last_seen)
            finally:
                transaction.rollback()


class TenantFeatureContractTests(unittest.TestCase):
    def test_tenant_category_is_explicit_and_client_cannot_supply_generated_id(self):
        from persistguard.management import TenantCreate
        from pydantic import ValidationError

        self.assertEqual(TenantCreate(name="Public Office", category="public").category, "public")
        self.assertEqual(TenantCreate(name="Private Company").category, "private")
        with self.assertRaises(ValidationError):
            TenantCreate(name="Invalid", category="internal")
        with self.assertRaises(ValidationError):
            TenantCreate(name="Forged", id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")

    def test_group_contract_bounds_names_and_endpoint_assignment_batch(self):
        from persistguard.management import TenantGroupAssignment, TenantGroupCreate
        from pydantic import ValidationError

        self.assertEqual(TenantGroupCreate(name="  Incident Response  ").name, "Incident Response")
        with self.assertRaises(ValidationError):
            TenantGroupCreate(name=" ")
        with self.assertRaises(ValidationError):
            TenantGroupCreate(name="x" * 101)
        self.assertEqual(len(TenantGroupAssignment(endpoint_ids=["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"]).endpoint_ids), 1)
        with self.assertRaises(ValidationError):
            TenantGroupAssignment(endpoint_ids=[])

    def test_group_membership_has_database_enforced_tenant_composite_foreign_key(self):
        from persistguard.models import Endpoint, TenantGroup

        constraints = {constraint.name: constraint for constraint in Endpoint.__table__.foreign_key_constraints}
        self.assertIn("fk_endpoints_group_tenant", constraints)
        self.assertEqual(
            {element.target_fullname for element in constraints["fk_endpoints_group_tenant"].elements},
            {"tenant_groups.id", "tenant_groups.organization_id"},
        )
        self.assertIn("uq_tenant_groups_id_org", {constraint.name for constraint in TenantGroup.__table__.constraints})
