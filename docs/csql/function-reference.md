# CSQL Function & Aggregation Reference

- **Predicate Functions:** `exists(field)`, `missing(field)`
- **Stats Aggregations:** `count`, `sum(field)`, `avg(field)`, `min(field)`, `max(field)`, `dc(field)` (distinct count), with optional `as <alias>` and `by <field1>, <field2>`.
- **Time Modifiers:** `earliest=-15m`, `earliest=-1h`, `earliest=-24h`, `earliest=-7d`.
