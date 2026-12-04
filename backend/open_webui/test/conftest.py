import os
import tempfile

os.environ.setdefault('DATA_DIR', tempfile.mkdtemp(prefix='owui-test-'))
os.environ.setdefault('WEBUI_SECRET_KEY', 'test-secret')
