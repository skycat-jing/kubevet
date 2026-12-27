import unittest

from kubevet.yamlmini import YamlError, parse_scalar, parse_yaml


class YamlParserTests(unittest.TestCase):
    def test_simple_mapping(self):
        docs = parse_yaml("kind: Pod\nmetadata:\n  name: web\n")
        self.assertEqual(docs, [{"kind": "Pod", "metadata": {"name": "web"}}])

    def test_sequence_of_mappings(self):
        text = "items:\n  - name: a\n    value: 1\n  - name: b\n    value: 2\n"
        self.assertEqual(
            parse_yaml(text),
            [{"items": [{"name": "a", "value": 1}, {"name": "b", "value": 2}]}],
        )

    def test_sequence_of_scalars(self):
        self.assertEqual(parse_yaml("args:\n  - one\n  - two\n"), [{"args": ["one", "two"]}])

    def test_nested_list_in_list_item(self):
        text = "spec:\n  containers:\n    - name: web\n      ports:\n        - containerPort: 80\n          hostPort: 8080\n"
        docs = parse_yaml(text)
        self.assertEqual(docs[0]["spec"]["containers"][0]["ports"][0]["hostPort"], 8080)

    def test_inline_list_and_quotes(self):
        docs = parse_yaml('verbs: ["get", "list"]\nname: \'a: b\'\n')
        self.assertEqual(docs, [{"verbs": ["get", "list"], "name": "a: b"}])

    def test_comments_are_removed_outside_quotes(self):
        docs = parse_yaml('name: web # trailing\nurl: "http://x/#y"\n# full line\n')
        self.assertEqual(docs, [{"name": "web", "url": "http://x/#y"}])

    def test_multi_document(self):
        docs = parse_yaml("---\nkind: Pod\n---\nkind: Service\n")
        self.assertEqual([d["kind"] for d in docs], ["Pod", "Service"])

    def test_multi_document_with_inline_start(self):
        docs = parse_yaml("--- kind: Pod\n---\nkind: Service\n")
        self.assertEqual([d["kind"] for d in docs], ["Pod", "Service"])

    def test_block_scalar(self):
        text = "data:\n  script: |\n    echo one\n    echo two\nname: x\n"
        docs = parse_yaml(text)
        self.assertEqual(docs[0]["data"]["script"], "echo one\necho two")
        self.assertEqual(docs[0]["name"], "x")

    def test_empty_value(self):
        docs = parse_yaml("metadata:\n  annotations:\nspec: {}\n")
        self.assertIsNone(docs[0]["metadata"]["annotations"])
        self.assertEqual(docs[0]["spec"], {})

    def test_scalars(self):
        self.assertIs(parse_scalar("true"), True)
        self.assertIs(parse_scalar("false"), False)
        self.assertIsNone(parse_scalar("null"))
        self.assertEqual(parse_scalar("8080"), 8080)
        self.assertEqual(parse_scalar("nginx:1.27"), "nginx:1.27")
        self.assertEqual(parse_scalar('"quoted"'), "quoted")

    def test_tab_indentation_is_rejected(self):
        with self.assertRaises(YamlError):
            parse_yaml("kind: Pod\n\tname: web\n")

    def test_bad_line_is_rejected(self):
        with self.assertRaises(YamlError):
            parse_yaml("kind: Pod\njust a word\n")


if __name__ == "__main__":
    unittest.main()
