# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def run_plugin(params)
    code = File.read(params[:file])
    eval(code)
  end
end
