"""Add stored CycloneDX output to scans."""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "a74e33d9e5f1"
down_revision: Union[str, Sequence[str], None] = "ec9bc0d523be"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("sbom_json", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("scans", "sbom_json")
