// The interface's language is a single global, and several tests set it:
// the render harness switches to Arabic, the extract tests to English. xUnit
// runs test classes in parallel by default, so one test could change the
// language between another test building a string and asserting on it. That is
// exactly how a date assertion failed on CI while passing here.
//
// A suite that drives one global runs one test at a time. This is the honest
// fix: the alternative is to make every test restate the language and hope.
using Xunit;

[assembly: CollectionBehavior(DisableTestParallelization = true)]
