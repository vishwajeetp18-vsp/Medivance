import os
from jinja2 import Environment, FileSystemLoader, exceptions

template_dir = r"C:\Users\vishwajeet patil\OneDrive\画像\Desktop\Flask\templates"
env = Environment(loader=FileSystemLoader(template_dir))

errors_found = False
for filename in os.listdir(template_dir):
    if filename.endswith(".html"):
        try:
            # Note: Filters like 'title' are standard, but custom or complex ones might fail
            # We are specifically looking for Syntax Errors here.
            env.get_template(filename)
        except exceptions.TemplateSyntaxError as e:
            print(f"ERROR in {filename}: {e}")
            errors_found = True
        except Exception as e:
            # Ignore non-syntax errors for now as we haven't configured all filters/globals
            pass

if not errors_found:
    print("SUCCESS: All templates passed Jinja2 syntax check.")
else:
    print("FAILURE: Template syntax errors still exist.")
