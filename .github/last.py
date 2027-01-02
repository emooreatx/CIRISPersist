import sys
K="src/store/copied.rs"
P={"none":(K,"        self.round(false)?;\n","        self.round(false)?;\n"),
"mend":(K,"        self.round(false)?;\n","        if let Err(e) = self.round(false) {\n            // neither the last step nor this one again: what was noted is used up\n            (self.said, self.tidying) = (None, None);\n            return Err(e);\n        }\n"),
"lock":("src/files/mod.rs",'            "lock" => {}\n','            "lock" => names.push(name),\n'),
"reserve":(K,'["reserve", "closed", MAKING','["closed", "closed", MAKING')}
f,a,b=P[sys.argv[1]];s=open(f).read();assert s.count(a)==1;open(f,"w").write(s.replace(a,b))
