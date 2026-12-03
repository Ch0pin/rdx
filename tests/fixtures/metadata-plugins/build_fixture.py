"""Regenerate the synthetic metadata fixture; requires javac and Android d8."""
import argparse
from pathlib import Path
import subprocess
import tempfile

SOURCES = {
    'retrofit2/http/GET.java': '''package retrofit2.http;
import java.lang.annotation.*;
@Retention(RetentionPolicy.RUNTIME) @Target(ElementType.METHOD)
public @interface GET { String value() default ""; }
''',
    'retrofit2/http/Url.java': '''package retrofit2.http;
import java.lang.annotation.*;
@Retention(RetentionPolicy.RUNTIME) @Target(ElementType.PARAMETER)
public @interface Url {}
''',
    'retrofit2/http/Header.java': '''package retrofit2.http;
import java.lang.annotation.*;
@Retention(RetentionPolicy.RUNTIME) @Target(ElementType.PARAMETER)
public @interface Header { String value(); }
''',
    'demo/Tag.java': '''package demo;
import java.lang.annotation.*;
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE,ElementType.FIELD,ElementType.METHOD,ElementType.PARAMETER})
public @interface Tag { String value(); }
''',
    'demo/Owner.java': '''package demo;
@Tag("class") public class Owner {
 @Tag("field") public String value;
 @Tag("method") public void take(@Tag("parameter") String input) { value=input; }
}
''',
    'demo/Api.java': '''package demo;
import retrofit2.http.*;
public interface Api {
 @GET("users") String users();
 @GET String download(@Url String url, @Header("Authorization") String token);
''' + ''.join(f' @GET("item/{i}") String item{i}();\n' for i in range(9)) + '}\n',
}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--d8',required=True,type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='rdx-metadata-fixture-') as work:
        work=Path(work);classes=work/'classes';dex=work/'dex';classes.mkdir();dex.mkdir()
        paths=[]
        for name,source in SOURCES.items():
            path=work/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(source);paths.append(str(path))
        subprocess.run(['javac','--release','8','-d',str(classes),*paths],check=True)
        subprocess.run([str(args.d8),'--min-api','21','--output',str(dex),*map(str,sorted(classes.rglob('*.class')))],check=True)
        output=Path(__file__).with_name('classes.dex')
        output.write_bytes((dex/'classes.dex').read_bytes())
        print(f'{output}: {output.stat().st_size} bytes')
if __name__=='__main__':main()
