# tf-count-to-foreach-advisor
Parses Terraform HCL offline and separates safe count toggles from list fan-outs that should be for_each, flags count.index cross-list indexing, and emits the moved blocks needed to migrate without a destroy.
