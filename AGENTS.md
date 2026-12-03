# Working in this repo

## C code

- Run every change to the C code in `src/cext/` under valgrind with the tests
  that exercise it, as shown below.
- Valgrind must find no memory errors. The run exits with 99 when it finds one.
- No definitely lost record that passes through `src/cext/` may remain. The
  `awk` below prints only those records because CPython leaves thousands of
  its own blocks unfreed at exit.
- One block that `PyDict_SetItemString` allocated for a dict key is CPython
  interning the key and is not a leak. A leak in the extension grows with the
  number of events.

```sh
python3 setup.py -q build_ext --build-lib /tmp/cext --build-temp /tmp/cext/tmp
PYTHONPATH=/tmp/cext:src PYTHONMALLOC=malloc valgrind -q --leak-check=full \
  --show-leak-kinds=definite --errors-for-leak-kinds=none --error-exitcode=99 \
  --num-callers=60 --log-file=/tmp/cext-valgrind.log \
  python3 -m pytest tests/test_cext.py
awk '/^==[0-9]+== $/ {
       if (r ~ /definitely lost/ && r ~ /(auparse_[a-z]+|truenas_auparse)\.c:/)
         print r
       r = ""; next
     }
     { r = r "\n" $0 }' /tmp/cext-valgrind.log
```

## Commits

- Write a terse subject and wrap the body at 72 columns.
- Say what changed and why it was wrong. Do not describe the review or the
  agent.
- Make one commit per logical change.
- Write commit messages and pull request descriptions in the same plain style
  as comments.

## Comments

- Write few comments. Write a comment only for complex logic or a decision
  that is not clear.
- Use plain words.
- Keep each thought in one complete sentence rather than breaking it into
  short sentences or fragments.
- Do not glue separate thoughts into one sentence with commas, colons or
  semicolons.
- Leave out asides and clauses that the reader does not need.
- Do not repeat what the code says. Leave out history and figures from a
  single run.
- Wrap code and comments at 120 columns and Markdown at 80.
