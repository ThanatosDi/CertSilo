from typing import Annotated

from fastapi import Depends
from sqlalchemy.orm import Session

from certsilo.crypto import Cipher, get_cipher
from certsilo.db import get_session

SessionDep = Annotated[Session, Depends(get_session)]
CipherDep = Annotated[Cipher, Depends(get_cipher)]

# TODO: auth dependency (JWT / session) — every router except /health must require it.
