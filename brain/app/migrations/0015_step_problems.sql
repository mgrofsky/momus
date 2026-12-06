-- Why an answer was invalid (app/analyst/runner.py): the schema check's problems, each a path and a rule name in the
-- fixed form runner.PROBLEM_RE accepts (never the model's value), as a JSON list of at most runner.MAX_PROBLEMS.
ALTER TABLE agent_steps ADD COLUMN problems TEXT CHECK(problems IS NULL OR (typeof(problems) = 'text' AND length(problems) <= 8000));
