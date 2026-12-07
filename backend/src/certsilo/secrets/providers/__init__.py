"""One module per external secret manager. Importing this package registers them all."""

from certsilo.secrets.providers import (  # noqa: F401
    bitwarden,
    gcp_secret_manager,
    onepassword,
    proton_pass,
)
