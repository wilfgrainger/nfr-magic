# Patterns seen in django: field names in kwargs, deliberate narrow excepts, ML eval mode.
import pickle
try:
    import yaml
except ImportError:
    pass


def validate_passwords(password1_field_name="password1", password2_field_name="password2"):
    return password1_field_name, password2_field_name


def predict(model, x):
    model.eval()
    return model(x)


def load_cache(blob):
    return pickle.loads(blob)
