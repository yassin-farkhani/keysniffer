from keysniffer.diff import parse_diff

MODIFIED = """\
diff --git a/app/config.py b/app/config.py
index 3b18e51..a9c1f02 100644
--- a/app/config.py
+++ b/app/config.py
@@ -1,4 +1,5 @@
 import os
-DEBUG = True
+DEBUG = False
+TIMEOUT = 30

 def load():
@@ -20,2 +21,3 @@ def save():
     pass
+    return None
 # end
"""


def test_added_lines_keep_their_new_line_numbers():
    [diff_file] = parse_diff(MODIFIED)
    assert diff_file.path == "app/config.py"
    assert diff_file.added == [(2, "DEBUG = False"), (3, "TIMEOUT = 30"), (22, "    return None")]


def test_new_deleted_and_binary_files():
    text = """\
diff --git a/new.txt b/new.txt
new file mode 100644
--- /dev/null
+++ b/new.txt
@@ -0,0 +1 @@
+hello
diff --git a/old.txt b/old.txt
deleted file mode 100644
--- a/old.txt
+++ /dev/null
@@ -1 +0,0 @@
-bye
diff --git a/logo.png b/logo.png
Binary files a/logo.png and b/logo.png differ
"""
    assert [(f.path, f.added) for f in parse_diff(text)] == [("new.txt", [(1, "hello")])]


def test_lines_that_look_like_headers_inside_a_hunk_are_content():
    text = """\
diff --git a/notes.md b/notes.md
--- a/notes.md
+++ b/notes.md
@@ -1 +1,2 @@
 title
++++ b/not-a-header
"""
    [diff_file] = parse_diff(text)
    assert diff_file.added == [(2, "+++ b/not-a-header")]


def test_text_after_a_hunk_is_not_part_of_it():
    # git log -p puts the next commit right after the last hunk.
    text = MODIFIED + """\
commit 1f0e3dad99908345f7439f8ffabdffc4f8b2e6e1
Author: Someone <someone@example.com>

    +not an added line
"""
    [diff_file] = parse_diff(text)
    assert len(diff_file.added) == 3


def test_no_newline_marker_is_skipped():
    text = """\
diff --git a/a.txt b/a.txt
--- a/a.txt
+++ b/a.txt
@@ -1 +1 @@
-old
\\ No newline at end of file
+new
\\ No newline at end of file
"""
    [diff_file] = parse_diff(text)
    assert diff_file.added == [(1, "new")]


def test_quoted_path_is_decoded():
    text = """\
diff --git "a/caf\\303\\251 menu.txt" "b/caf\\303\\251 menu.txt"
--- "a/caf\\303\\251 menu.txt"
+++ "b/caf\\303\\251 menu.txt"
@@ -0,0 +1 @@
+espresso
"""
    [diff_file] = parse_diff(text)
    assert diff_file.path == "café menu.txt"


def test_form_feed_inside_a_line_does_not_split_it():
    text = (
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
        "@@ -0,0 +1,2 @@\n+x = 1  \f# page\n+y = 2\n"
    )
    [diff_file] = parse_diff(text)
    assert diff_file.added == [(1, "x = 1  \f# page"), (2, "y = 2")]

