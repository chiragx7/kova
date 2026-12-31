package types

import (
	"fmt"
	"strings"
)

// Type represents a resolved Kova type.
type Type interface {
	String() string
	Equals(other Type) bool
}

// PrimKind enumerates built-in primitive types.
type PrimKind int

const (
	PrimInt PrimKind = iota
	PrimFloat
	PrimBool
	PrimString
	PrimVoid
	PrimError // poison type to prevent cascading error noise
	PrimRange // Int..Int range
)

type PrimType struct {
	Kind PrimKind
}

var (
	Int    = &PrimType{Kind: PrimInt}
	Float  = &PrimType{Kind: PrimFloat}
	Bool   = &PrimType{Kind: PrimBool}
	String = &PrimType{Kind: PrimString}
	Void   = &PrimType{Kind: PrimVoid}
	ErrT   = &PrimType{Kind: PrimError}
	Range  = &PrimType{Kind: PrimRange}
)

func (p *PrimType) String() string {
	switch p.Kind {
	case PrimInt:
		return "Int"
	case PrimFloat:
		return "Float"
	case PrimBool:
		return "Bool"
	case PrimString:
		return "String"
	case PrimVoid:
		return "Void"
	case PrimRange:
		return "Range"
	case PrimError:
		return "<error>"
	default:
		return "<unknown>"
	}
}

func (p *PrimType) Equals(other Type) bool {
	if o, ok := other.(*PrimType); ok {
		if p.Kind == PrimError || o.Kind == PrimError {
			return true
		}
		return p.Kind == o.Kind
	}
	return p.Kind == PrimError
}

func IsError(t Type) bool {
	if t == nil {
		return true
	}
	p, ok := t.(*PrimType)
	return ok && p.Kind == PrimError
}

type ListType struct {
	Elem Type
}

func (l *ListType) String() string {
	return fmt.Sprintf("List<%s>", l.Elem.String())
}

func (l *ListType) Equals(other Type) bool {
	if IsError(other) {
		return true
	}
	o, ok := other.(*ListType)
	if !ok {
		return false
	}
	return l.Elem.Equals(o.Elem)
}

type MapType struct {
	Key Type
	Val Type
}

func (m *MapType) String() string {
	return fmt.Sprintf("Map<%s, %s>", m.Key.String(), m.Val.String())
}

func (m *MapType) Equals(other Type) bool {
	if IsError(other) {
		return true
	}
	o, ok := other.(*MapType)
	if !ok {
		return false
	}
	return m.Key.Equals(o.Key) && m.Val.Equals(o.Val)
}

type OptionType struct {
	Inner Type
}

func (o *OptionType) String() string {
	return fmt.Sprintf("Option<%s>", o.Inner.String())
}

func (o *OptionType) Equals(other Type) bool {
	if IsError(other) {
		return true
	}
	ot, ok := other.(*OptionType)
	if !ok {
		return false
	}
	return o.Inner.Equals(ot.Inner)
}

type ResultType struct {
	Ok  Type
	Err Type
}

func (r *ResultType) String() string {
	return fmt.Sprintf("Result<%s, %s>", r.Ok.String(), r.Err.String())
}

func (r *ResultType) Equals(other Type) bool {
	if IsError(other) {
		return true
	}
	rt, ok := other.(*ResultType)
	if !ok {
		return false
	}
	return r.Ok.Equals(rt.Ok) && r.Err.Equals(rt.Err)
}

type StructType struct {
	Pkg        string // canonical package name ("" for root)
	Name       string
	Fields     map[string]Type
	FieldOrder []string
}

func (s *StructType) String() string { return s.Name }
func (s *StructType) Equals(other Type) bool {
	if IsError(other) {
		return true
	}
	o, ok := other.(*StructType)
	return ok && s.Pkg == o.Pkg && s.Name == o.Name
}

type EnumType struct {
	Pkg          string // canonical package name ("" for root)
	Name         string
	Variants     map[string][]Type
	VariantOrder []string
}

func (e *EnumType) String() string { return e.Name }
func (e *EnumType) Equals(other Type) bool {
	if IsError(other) {
		return true
	}
	o, ok := other.(*EnumType)
	return ok && e.Pkg == o.Pkg && e.Name == o.Name
}

type ParamInfo struct {
	Name    string
	Mutable bool
	Type    Type
}

type FnType struct {
	Name   string
	Params []ParamInfo
	Return Type
}

func (f *FnType) String() string {
	var parts []string
	for _, p := range f.Params {
		if p.Mutable {
			parts = append(parts, "mut "+p.Type.String())
		} else {
			parts = append(parts, p.Type.String())
		}
	}
	return fmt.Sprintf("fn(%s) -> %s", strings.Join(parts, ", "), f.Return.String())
}

func (f *FnType) Equals(other Type) bool {
	if IsError(other) {
		return true
	}
	o, ok := other.(*FnType)
	if !ok || len(f.Params) != len(o.Params) || !f.Return.Equals(o.Return) {
		return false
	}
	for i := range f.Params {
		if !f.Params[i].Type.Equals(o.Params[i].Type) {
			return false
		}
	}
	return true
}

type ModuleType struct {
	Name    string
	Members map[string]Type
}

func (m *ModuleType) String() string { return "module " + m.Name }
func (m *ModuleType) Equals(other Type) bool {
	if IsError(other) {
		return true
	}
	o, ok := other.(*ModuleType)
	return ok && m.Name == o.Name
}
