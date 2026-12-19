"""Start the client that the seed carries as the guest's init. The seed disk forbids execution; /run allows it."""
import os
import shutil
import sys

SEED_CLIENT = '/run/seed/perimeter'
CLIENT = '/run/perimeter-guest'
EXECUTABLE = 0o755
GUEST_COMMAND = '_guest'

shutil.copyfile(SEED_CLIENT, CLIENT)
os.chmod(CLIENT, EXECUTABLE)
os.execv(CLIENT, [CLIENT, GUEST_COMMAND, *sys.argv[1:]])
