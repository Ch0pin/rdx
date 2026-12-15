.class public final Lsample/Bytecode;
.super Ljava/lang/Object;

.annotation runtime Lsample/Complex;
    value = .subannotation Lsample/Nested;
        text = "hello\n\u00e9\ud83d\ude00"
    .end subannotation
    types = {Ljava/lang/String;, [I}
    policy = .enum Lsample/Mode;->DEFAULT:Lsample/Mode;
.end annotation

.field public static final title:Ljava/lang/String; = "line\n\u0001"
.field private static volatile counter:I

.method public static choose(I)I
    .registers 2
    :start
    packed-switch p0, :packed
    sparse-switch p0, :sparse
    const/4 v0, -0x1
    :end
    return v0
    :first
    const/4 v0, 0x1
    return v0
    :second
    const/4 v0, 0x2
    return v0
    :failed
    move-exception v0
    const/4 v0, 0x0
    return v0
    .catch Ljava/lang/Exception; {:start .. :end} :failed
    .catchall {:start .. :end} :failed
    :packed
    .packed-switch -0x2
        :first
        :second
    .end packed-switch
    :sparse
    .sparse-switch
        -0x64 -> :first
        0x64 -> :second
    .end sparse-switch
.end method

.method public static choose(JLjava/lang/String;)Ljava/lang/String;
    .registers 5
    .param p2
        .annotation runtime Lsample/Flag;
        .end annotation
    .end param
    const-wide v0, -0x8000000000000000L
    const-wide/high16 v0, 0x1000000000000L
    invoke-virtual {p2}, Ljava/lang/String;->trim()Ljava/lang/String;
    move-result-object v0
    return-object v0
.end method

.method public static data()[B
    .registers 2
    const/4 v1, 0x3
    new-array v0, v1, [B
    fill-array-data v0, :bytes
    return-object v0
    :bytes
    .array-data 1
        0xfft
        0x00t
        0x80t
    .end array-data
.end method

.method public static dynamic()V
    .registers 2
    const-method-type v0, ()V
    const-method-handle v1, invoke-static@Lsample/Bytecode;->data()[B
    invoke-custom {}, call_site_0("run", ()V, "test")@Lsample/Bootstrap;->create(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/String;)Ljava/lang/invoke/CallSite;
    return-void
.end method
